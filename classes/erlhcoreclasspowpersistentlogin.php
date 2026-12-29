<?php

/**
 * IP-independent persistent operator login ("Stay logged in") for lhc-powcaptcha (v1.5.7).
 *
 * Disabled by default (`pow_persistent_login = 0`). When enabled in site_admin/system/recaptcha:
 *  - Issues an HttpOnly, SameSite=Lax (and Secure over HTTPS) split-token cookie
 *    `lhc_pow_persist` formatted as `<selector:32hex>.<validator:64hex>`.
 *  - Only HMAC-SHA256 hashes of the validator are stored in `lh_chat_config`
 *    (`powcaptcha_persistent_sessions`, hidden row).
 *  - Does NOT bind sessions to the client IP address so dynamic IPs, VPNs and mobile
 *    networks do not log operators out when the PHP session expires.
 *  - Rotates the validator on each session restoration with a short grace window (30s)
 *    for concurrent AJAX requests (e.g. chat/syncadmin). Presenting an older validator
 *    after the grace window revokes the persistent session immediately.
 *  - Automatically invalidates sessions when the operator password changes (`pw_tag`),
 *    when the account is disabled or marked `force_logout`, or when the operator logs out.
 */
#[\AllowDynamicProperties]
class erLhcoreClassPowPersistentLogin
{
    public const COOKIE_NAME = 'lhc_pow_persist';
    private const CONFIG_IDENTIFIER = 'powcaptcha_persistent_sessions';

    private const DEFAULT_DAYS = 365;
    private const MIN_DAYS = 1;
    private const MAX_DAYS = 365;

    private const ROTATION_GRACE_SECONDS = 30;
    private const MAX_PER_USER = 10;
    private const MAX_TOTAL = 80;
    private const MAX_BYTES = 60000;

    private static bool $restoring = false;

    public static function hasCookie(): bool
    {
        $raw = isset($_COOKIE[self::COOKIE_NAME]) ? (string)$_COOKIE[self::COOKIE_NAME] : '';
        return (bool)preg_match('/^[a-f0-9]{32}\.[a-f0-9]{64}$/', $raw);
    }

    /**
     * Attempts to restore an expired PHP operator session from the persistent cookie.
     * Safe to call on every request: returns immediately with zero DB queries when
     * no valid cookie is present.
     */
    public static function tryAutoLogin(): bool
    {
        if (self::$restoring || PHP_SAPI === 'cli' || !self::hasCookie() || !self::isEligibleRequest()) {
            return false;
        }

        if (!class_exists('erLhcoreClassUser') || !class_exists('erLhcoreClassModelChatConfig') || !class_exists('ezcDbInstance')) {
            return false;
        }

        try {
            $settings = erLhcoreClassPowCaptcha::getRecaptchaSettings();
            if (empty($settings['pow_persistent_login'])) {
                self::clearCookie();
                return false;
            }

            $currentUser = \erLhcoreClassUser::instance();
            if ($currentUser->isLogged()) {
                return false;
            }

            if (!preg_match('/^([a-f0-9]{32})\.([a-f0-9]{64})$/', (string)$_COOKIE[self::COOKIE_NAME], $m)) {
                self::clearCookie();
                return false;
            }

            $selector = $m[1];
            $validator = $m[2];
            $now = time();

            $all = self::loadSessions();
            if (!isset($all[$selector]) || !is_array($all[$selector])) {
                self::clearCookie();
                return false;
            }

            $entry = $all[$selector];
            $uid = (int)($entry['uid'] ?? 0);

            if ($uid <= 0 || empty($entry['expires_at']) || (int)$entry['expires_at'] < $now) {
                unset($all[$selector]);
                self::writeSessions($all);
                self::clearCookie();
                return false;
            }

            if (!class_exists('erLhcoreClassModelUser')) {
                return false;
            }

            $user = \erLhcoreClassModelUser::fetch($uid);
            if (!($user instanceof \erLhcoreClassModelUser) || empty($user->id)) {
                unset($all[$selector]);
                self::writeSessions($all);
                self::clearCookie();
                return false;
            }

            // Respect disabled accounts, force_logout and disable_autologin flags
            if (
                (isset($user->disabled) && (int)$user->disabled === 1)
                || (isset($user->force_logout) && (int)$user->force_logout === 1)
                || (isset($user->disable_autologin) && (int)$user->disable_autologin === 1)
            ) {
                unset($all[$selector]);
                self::writeSessions($all);
                self::clearCookie();
                self::logAttempt('persistent_login_revoked', false, (string)$user->username);
                return false;
            }

            // Automatically invalidate when the operator's password changes
            $expectedPwTag = self::computePasswordTag($user);
            if ($expectedPwTag !== '' && !empty($entry['pw_tag']) && !hash_equals((string)$entry['pw_tag'], $expectedPwTag)) {
                unset($all[$selector]);
                self::writeSessions($all);
                self::clearCookie();
                self::logAttempt('persistent_login_revoked', false, (string)$user->username);
                return false;
            }

            $providedHash = self::hashValidator($validator, $selector);
            $currentHash = isset($entry['val_hash']) ? (string)$entry['val_hash'] : '';
            $matchesCurrent = ($currentHash !== '' && hash_equals($currentHash, $providedHash));

            $matchesPrevGrace = false;
            if (!$matchesCurrent) {
                $prevHash = isset($entry['prev_val_hash']) ? (string)$entry['prev_val_hash'] : '';
                $graceUntil = isset($entry['prev_grace_until']) ? (int)$entry['prev_grace_until'] : 0;
                if ($prevHash !== '' && $graceUntil >= $now && hash_equals($prevHash, $providedHash)) {
                    $matchesPrevGrace = true;
                }
            }

            if (!$matchesCurrent && !$matchesPrevGrace) {
                // Validator mismatch outside the short concurrent-request grace window -> revoke
                unset($all[$selector]);
                self::writeSessions($all);
                self::clearCookie();
                self::logAttempt('persistent_login_replay_revoked', false, (string)$user->username);
                error_log('lhc_powcaptcha persistent_replay_revoked user_id:' . $uid . ' selector:' . substr($selector, 0, 8));
                return false;
            }

            self::$restoring = true;
            try {
                // Pass false for LHC's legacy rememberMe so it does not create a competing IP-bound lhc_rm_u cookie
                $loggedIn = (bool)$currentUser->setLoggedUser($uid, false);
            } finally {
                self::$restoring = false;
            }

            if (!$loggedIn) {
                return false;
            }

            $ip = erLhcoreClassPowCaptcha::getClientIp();
            $ua = self::getSanitizedUa();

            // Rotate validator only when presenting the current token and headers can carry the new cookie.
            // Concurrent requests hitting the 30s grace window keep the already-rotated server hash untouched.
            if ($matchesCurrent && !headers_sent()) {
                $days = self::normalizeDays($settings['pow_persistent_login_days'] ?? self::DEFAULT_DAYS);
                $expiresAt = $now + ($days * 86400);
                $newValidator = bin2hex(random_bytes(32));

                $entry['prev_val_hash'] = $currentHash;
                $entry['prev_grace_until'] = $now + self::ROTATION_GRACE_SECONDS;
                $entry['val_hash'] = self::hashValidator($newValidator, $selector);
                $entry['last_used_at'] = $now;
                $entry['rotated_at'] = $now;
                $entry['last_ip'] = $ip;
                $entry['ua'] = substr($ua, 0, 120);
                $entry['label'] = self::parseDeviceLabel($ua);
                $entry['expires_at'] = $expiresAt;

                $all[$selector] = $entry;
                self::writeSessions($all);
                self::setCookie($selector, $newValidator, $expiresAt);
                self::logAttempt('persistent_login_ok', true, (string)$user->username);
            } elseif ($matchesCurrent) {
                // Headers already sent: update usage metadata only without invalidating the client cookie
                $entry['last_used_at'] = $now;
                $entry['last_ip'] = $ip;
                $all[$selector] = $entry;
                self::writeSessions($all);
            }

            return true;
        } catch (\Throwable $e) {
            error_log('lhc_powcaptcha persistent_autologin_failed: ' . $e->getMessage());
            return false;
        }
    }

    /**
     * Issues a new persistent login cookie after a successful operator authentication.
     *
     * @param object|null $currentUser Live Helper Chat user object
     * @param string      $ip          Client IP recorded for audit/display only (not enforced)
     * @param bool|null   $rememberMe  Optional override for $_POST['rememberMe'] (used after 2FA step)
     */
    public static function maybeIssue($currentUser, string $ip = '', ?bool $rememberMe = null): ?string
    {
        if (self::$restoring || !is_object($currentUser) || !method_exists($currentUser, 'getUserData')) {
            return null;
        }

        try {
            $settings = erLhcoreClassPowCaptcha::getRecaptchaSettings();
            if (empty($settings['pow_persistent_login'])) {
                return null;
            }

            $requireRemember = !isset($settings['pow_persistent_login_require_remember']) || (int)$settings['pow_persistent_login_require_remember'] === 1;
            $hasRemember = ($rememberMe !== null) ? $rememberMe : (isset($_POST['rememberMe']) && (int)$_POST['rememberMe'] === 1);

            if ($requireRemember && !$hasRemember) {
                return null;
            }

            $user = $currentUser->getUserData();
            if (!is_object($user) || empty($user->id)) {
                return null;
            }

            if (isset($user->disable_autologin) && (int)$user->disable_autologin === 1) {
                return null;
            }

            $uid = (int)$user->id;
            $days = self::normalizeDays($settings['pow_persistent_login_days'] ?? self::DEFAULT_DAYS);
            $now = time();
            $expiresAt = $now + ($days * 86400);

            $all = self::loadSessions();

            // Replace any existing persistent session bound to this browser cookie
            $existingSelector = self::extractCurrentSelector();
            if ($existingSelector !== null && isset($all[$existingSelector])) {
                unset($all[$existingSelector]);
            }

            // Prune expired entries first
            foreach ($all as $sel => $item) {
                if (!is_array($item) || empty($item['expires_at']) || (int)$item['expires_at'] < $now) {
                    unset($all[$sel]);
                }
            }

            // Enforce per-user session limit (drop oldest last_used_at)
            $userSelectors = array();
            foreach ($all as $sel => $item) {
                if ((int)($item['uid'] ?? 0) === $uid) {
                    $userSelectors[$sel] = (int)($item['last_used_at'] ?? 0);
                }
            }
            if (count($userSelectors) >= self::MAX_PER_USER) {
                asort($userSelectors, SORT_NUMERIC);
                while (count($userSelectors) >= self::MAX_PER_USER) {
                    $drop = array_key_first($userSelectors);
                    unset($userSelectors[$drop], $all[$drop]);
                }
            }

            $selector = bin2hex(random_bytes(16));
            $validator = bin2hex(random_bytes(32));
            $ua = self::getSanitizedUa();

            $all[$selector] = array(
                'uid' => $uid,
                'val_hash' => self::hashValidator($validator, $selector),
                'prev_val_hash' => '',
                'prev_grace_until' => 0,
                'pw_tag' => self::computePasswordTag($user),
                'label' => self::parseDeviceLabel($ua),
                'ua' => substr($ua, 0, 120),
                'created_at' => $now,
                'last_used_at' => $now,
                'rotated_at' => $now,
                'last_ip' => $ip !== '' ? $ip : erLhcoreClassPowCaptcha::getClientIp(),
                'expires_at' => $expiresAt,
            );

            self::writeSessions($all);
            self::setCookie($selector, $validator, $expiresAt);
            self::logAttempt('persistent_login_issued', true, (string)$user->username);

            return $selector;
        } catch (\Throwable $e) {
            error_log('lhc_powcaptcha persistent_issue_failed: ' . $e->getMessage());
            return null;
        }
    }

    /**
     * Event listener for LHC 'user.after_logout'.
     * Revokes the current browser's persistent session on explicit logout.
     */
    public static function onAfterLogout($params = null): void
    {
        self::revokeCurrentSession();
    }

    public static function revokeCurrentSession(): void
    {
        try {
            $selector = self::extractCurrentSelector();
            if ($selector !== null) {
                self::revokeSession($selector);
            }
            self::clearCookie();
        } catch (\Throwable $e) {
            error_log('lhc_powcaptcha persistent_logout_revoke_failed: ' . $e->getMessage());
        }
    }

    public static function revokeSession(string $selector): bool
    {
        if (!preg_match('/^[a-f0-9]{32}$/', $selector)) {
            return false;
        }

        $all = self::loadSessions();
        if (isset($all[$selector])) {
            unset($all[$selector]);
            self::writeSessions($all);
            return true;
        }

        return false;
    }

    public static function clearAllSessions(): void
    {
        try {
            $stmt = \ezcDbInstance::get()->prepare('DELETE FROM `lh_chat_config` WHERE `identifier` = :id');
            $stmt->bindValue(':id', self::CONFIG_IDENTIFIER);
            $stmt->execute();
        } catch (\Throwable $e) {
            error_log('lhc_powcaptcha clear_persistent_failed: ' . $e->getMessage());
        }
    }

    public static function getSessionsList(): array
    {
        $all = self::loadSessions();
        $now = time();
        $list = array();
        $usersCache = array();

        foreach ($all as $selector => $item) {
            if (!is_array($item) || !preg_match('/^[a-f0-9]{32}$/', (string)$selector)) {
                continue;
            }
            $uid = (int)($item['uid'] ?? 0);
            if (!isset($usersCache[$uid])) {
                $usersCache[$uid] = 'Operator #' . $uid;
                try {
                    if (class_exists('erLhcoreClassModelUser')) {
                        $u = \erLhcoreClassModelUser::fetch($uid);
                        if ($u instanceof \erLhcoreClassModelUser && !empty($u->username)) {
                            $usersCache[$uid] = (string)$u->username;
                        }
                    }
                } catch (\Throwable $e) {
                }
            }

            $expiresAt = (int)($item['expires_at'] ?? 0);
            $remaining = $expiresAt - $now;

            $list[] = array(
                'selector' => (string)$selector,
                'user_id' => $uid,
                'username' => $usersCache[$uid],
                'label' => (string)($item['label'] ?? 'Browser'),
                'ua' => (string)($item['ua'] ?? ''),
                'last_ip' => (string)($item['last_ip'] ?? ''),
                'created_at' => (int)($item['created_at'] ?? 0),
                'last_used_at' => (int)($item['last_used_at'] ?? 0),
                'expires_at' => $expiresAt,
                'remaining' => $remaining,
                'is_expired' => $remaining <= 0,
            );
        }

        usort($list, fn($a, $b) => $b['last_used_at'] <=> $a['last_used_at']);
        return $list;
    }

    public static function countSessions(): int
    {
        return count(self::loadSessions());
    }

    public static function countUsers(): int
    {
        $uids = array();
        foreach (self::loadSessions() as $item) {
            if (is_array($item) && isset($item['uid'])) {
                $uids[(int)$item['uid']] = true;
            }
        }
        return count($uids);
    }

    private static function normalizeDays($value): int
    {
        return max(self::MIN_DAYS, min(self::MAX_DAYS, (int)$value));
    }

    private static function isEligibleRequest(): bool
    {
        $uri = isset($_SERVER['REQUEST_URI']) ? (string)$_SERVER['REQUEST_URI'] : '';
        $method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper((string)$_SERVER['REQUEST_METHOD']) : 'GET';

        // Never auto-login during logout, password recovery, 2FA, captcha challenge or public widget/REST routes
        if (preg_match('~(?:^|/)(?:user/logout|user/forgotpassword|user/resetpassword|powcaptcha/challenge|powcaptcha/twofactor|chat/getstatus|chat/getonlineuserinfo|widgetrestapi|restapi|xml|socket)(?:/|\?|$)~i', $uri)) {
            return false;
        }

        // Explicit login form submissions must always go through password/PoW/2FA verification
        if ($method === 'POST' && preg_match('~(?:^|/)user/login(?:/|\?|$)~i', $uri)) {
            return false;
        }

        return true;
    }

    private static function extractCurrentSelector(): ?string
    {
        $raw = isset($_COOKIE[self::COOKIE_NAME]) ? (string)$_COOKIE[self::COOKIE_NAME] : '';
        if ($raw !== '' && preg_match('/^([a-f0-9]{32})\.[a-f0-9]{64}$/', $raw, $m)) {
            return $m[1];
        }
        return null;
    }

    private static function getSecret(): string
    {
        $secret = (string)\erConfigClassLhConfig::getInstance()->getSetting('site', 'secrethash');
        return hash('sha256', $secret . '|lhcpow_persist_v1');
    }

    private static function hashValidator(string $validator, string $selector): string
    {
        return hash_hmac('sha256', $validator, self::getSecret() . '|val|' . $selector);
    }

    private static function computePasswordTag($user): string
    {
        if (!is_object($user) || !isset($user->password) || (string)$user->password === '') {
            return '';
        }
        return substr(hash_hmac('sha256', (string)$user->password, self::getSecret()), 0, 16);
    }

    private static function setCookie(string $selector, string $validator, int $expiresAt): void
    {
        $val = $selector . '.' . $validator;
        if (!headers_sent()) {
            setcookie(self::COOKIE_NAME, $val, array(
                'expires' => $expiresAt,
                'path' => '/',
                'secure' => erLhcoreClassPowCaptcha::isHttps(),
                'httponly' => true,
                'samesite' => 'Lax',
            ));
        }
        $_COOKIE[self::COOKIE_NAME] = $val;
    }

    private static function clearCookie(): void
    {
        if (!headers_sent()) {
            setcookie(self::COOKIE_NAME, '', array(
                'expires' => time() - 3600,
                'path' => '/',
                'secure' => erLhcoreClassPowCaptcha::isHttps(),
                'httponly' => true,
                'samesite' => 'Lax',
            ));
        }
        unset($_COOKIE[self::COOKIE_NAME]);
    }

    private static function getSanitizedUa(): string
    {
        return isset($_SERVER['HTTP_USER_AGENT']) ? (string)preg_replace('/[^\x20-\x7E]/', '', (string)$_SERVER['HTTP_USER_AGENT']) : '';
    }

    private static function parseDeviceLabel(string $ua): string
    {
        $browser = 'Browser';
        if (stripos($ua, 'Edg/') !== false) {
            $browser = 'Edge';
        } elseif (stripos($ua, 'OPR/') !== false || stripos($ua, 'Opera') !== false) {
            $browser = 'Opera';
        } elseif (stripos($ua, 'Firefox/') !== false) {
            $browser = 'Firefox';
        } elseif (stripos($ua, 'Chrome/') !== false) {
            $browser = 'Chrome';
        } elseif (stripos($ua, 'Safari/') !== false) {
            $browser = 'Safari';
        }

        $os = 'Unknown OS';
        if (stripos($ua, 'Windows') !== false) {
            $os = 'Windows';
        } elseif (stripos($ua, 'Android') !== false) {
            $os = 'Android';
        } elseif (stripos($ua, 'iPhone') !== false || stripos($ua, 'iPad') !== false) {
            $os = 'iOS';
        } elseif (stripos($ua, 'Mac OS X') !== false || stripos($ua, 'Macintosh') !== false) {
            $os = 'macOS';
        } elseif (stripos($ua, 'Linux') !== false) {
            $os = 'Linux';
        }

        return $browser . ' / ' . $os;
    }

    private static function logAttempt(string $reason, bool $ok, string $username): void
    {
        try {
            $diff = erLhcoreClassPowCaptcha::getEffectiveDifficulty();
            erLhcoreClassPowCaptcha::recordAttempt('login_action', $ok, $reason, $diff, $username);
        } catch (\Throwable $e) {
        }
    }

    private static function loadSessions(): array
    {
        try {
            $stmt = \ezcDbInstance::get()->prepare('SELECT `value` FROM `lh_chat_config` WHERE `identifier` = :id');
            $stmt->bindValue(':id', self::CONFIG_IDENTIFIER);
            $stmt->execute();
            $raw = $stmt->fetchColumn();
            $decoded = is_string($raw) ? json_decode($raw, true) : null;
            return is_array($decoded) ? $decoded : array();
        } catch (\Throwable $e) {
            return array();
        }
    }

    private static function writeSessions(array $all): void
    {
        try {
            $now = time();
            foreach ($all as $k => $v) {
                if (!is_array($v) || empty($v['expires_at']) || (int)$v['expires_at'] < $now) {
                    unset($all[$k]);
                }
            }

            if (count($all) > self::MAX_TOTAL) {
                uasort($all, fn($a, $b) => ($a['last_used_at'] ?? 0) <=> ($b['last_used_at'] ?? 0));
                $all = array_slice($all, -self::MAX_TOTAL, null, true);
            }

            $json = json_encode($all);
            while ($json !== false && strlen($json) > self::MAX_BYTES && count($all) > 1) {
                uasort($all, fn($a, $b) => ($a['last_used_at'] ?? 0) <=> ($b['last_used_at'] ?? 0));
                array_shift($all);
                $json = json_encode($all);
            }

            if ($json === false) {
                return;
            }

            $stmt = \ezcDbInstance::get()->prepare(
                "INSERT INTO `lh_chat_config` (`identifier`, `value`, `type`, `explain`, `hidden`) VALUES (:id, :v, 0, '', 1) " .
                "ON DUPLICATE KEY UPDATE `value` = :v2"
            );
            $stmt->bindValue(':id', self::CONFIG_IDENTIFIER);
            $stmt->bindValue(':v', $json);
            $stmt->bindValue(':v2', $json);
            $stmt->execute();
        } catch (\Throwable $e) {
            error_log('lhc_powcaptcha write_persistent_failed: ' . $e->getMessage());
        }
    }
}
