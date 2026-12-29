<?php

/**
 * E-mail two-factor authentication with Trusted Device support (v1.5.6).
 *
 * Modes (configured in site_admin/system/recaptcha -> pow_2fa_mode):
 *  - 'device'       (default): requires e-mail code only on new/untrusted devices.
 *                    Trusted devices use an HttpOnly selector:validator cookie with
 *                    rotation on every login PLUS a non-exportable Web Crypto ECDSA P-256
 *                    key bound to the browser (IndexedDB). IP changes are allowed freely.
 *  - 'device_or_ip' : skips 2FA when either the trusted device OR the IP is recognized.
 *  - 'ip'           : legacy mode, requires e-mail code whenever the IP is not known.
 */
#[\AllowDynamicProperties]
class erLhcoreClassPowTwoFactor
{
    private const PENDING_IDENTIFIER = 'powcaptcha_2fa_pending';
    private const TD_IDENTIFIER = 'powcaptcha_trusted_devices';
    private const TD_COOKIE_NAME = 'lhc_pow_td';
    private const PENDING_COOKIE_NAME = 'lhc_pow_2fa_bind';

    private const MAX_PENDING = 200;
    private const RESEND_COOLDOWN = 60;
    private const MAX_RESENDS = 3;

    private const TD_CHALLENGE_TTL = 180;
    private const TD_MAX_PER_USER = 10;
    private const TD_MAX_TOTAL = 80;
    private const TD_MAX_BYTES = 60000;
    private const TD_REPLAY_MAX_ENTRIES = 64;

    public static function getMode(?array $settings = null): string
    {
        if ($settings === null) {
            $settings = erLhcoreClassPowCaptcha::getRecaptchaSettings();
        }
        $mode = isset($settings['pow_2fa_mode']) ? (string)$settings['pow_2fa_mode'] : 'device';
        return in_array($mode, array('device', 'device_or_ip', 'ip'), true) ? $mode : 'device';
    }

    public static function isDeviceMode(?array $settings = null): bool
    {
        return self::getMode($settings) !== 'ip';
    }

    public static function hasTrustedDeviceCookie(): bool
    {
        $raw = isset($_COOKIE[self::TD_COOKIE_NAME]) ? (string)$_COOKIE[self::TD_COOKIE_NAME] : '';
        return (bool)preg_match('/^[a-f0-9]{32}\.[a-f0-9]{64}$/', $raw);
    }

    public static function getPromptIntro(?array $settings = null): string
    {
        $t = erTranslationClassLhTranslation::getInstance();
        $mode = self::getMode($settings);
        if ($mode === 'ip') {
            return $t->getTranslation('pow/twofactor', 'You are signing in from a new IP address. We sent a 6-digit code to');
        }
        if ($mode === 'device_or_ip') {
            return $t->getTranslation('pow/twofactor', 'You are signing in from a new device or IP address. We sent a 6-digit code to');
        }
        return $t->getTranslation('pow/twofactor', 'You are signing in from a new device. We sent a 6-digit code to');
    }

    /**
     * Issues a short-lived signed challenge bound to the PHP session (survives session_regenerate_id).
     */
    public static function createDeviceChallenge(): array
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            @session_start();
        }

        if (empty($_SESSION['lhc_pow_td_ctx']) || !is_string($_SESSION['lhc_pow_td_ctx']) || !preg_match('/^[a-f0-9]{32}$/', $_SESSION['lhc_pow_td_ctx'])) {
            $_SESSION['lhc_pow_td_ctx'] = bin2hex(random_bytes(16));
        }

        $now = time();
        $payload = array(
            'n' => bin2hex(random_bytes(16)),
            't' => $now,
            'e' => $now + self::TD_CHALLENGE_TTL,
            'c' => hash_hmac('sha256', $_SESSION['lhc_pow_td_ctx'], self::getTdSecret()),
        );

        $encoded = self::base64UrlEncode((string)json_encode($payload));
        $sig = hash_hmac('sha256', $encoded, self::getTdSecret());

        return array(
            'challenge' => $encoded . '.' . $sig,
            'expires_in' => self::TD_CHALLENGE_TTL,
        );
    }

    public static function maybeChallenge($currentUser, string $ip, $tpl = null): bool
    {
        try {
            $s = erLhcoreClassPowCaptcha::getRecaptchaSettings();
            if ((int)$s['pow_2fa'] !== 1 || !is_object($currentUser)) {
                return false;
            }

            $u = $currentUser->getUserData();
            if (!is_object($u) || empty($u->id)) {
                return false;
            }

            $uid = (int)$u->id;
            $username = (string)$u->username;
            $mode = self::getMode($s);
            $diff = erLhcoreClassPowCaptcha::getEffectiveDifficulty($s, $ip);

            // Check trusted device (cookie selector:validator + non-exportable ECDSA P-256 signature)
            if ($mode === 'device' || $mode === 'device_or_ip') {
                if (self::verifyTrustedDevice($u, $ip, $s)) {
                    return false;
                }
            }

            // Legacy IP check (only when mode is 'ip' or 'device_or_ip')
            if (($mode === 'ip' || $mode === 'device_or_ip') && $ip !== '' && erLhcoreClassPowCaptcha::isIpKnown($uid, $ip)) {
                return false;
            }

            $email = trim((string)$u->email);

            if (filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
                erLhcoreClassPowCaptcha::recordAttempt('login_action', true, 'two_factor_skipped_no_email', $diff, $username);
                return false;
            }

            $token = bin2hex(random_bytes(16));
            $code = self::generateCode();
            $bind = bin2hex(random_bytes(16));

            $state = array(
                'uid' => $uid,
                'hash' => self::hashCode($code, $token),
                'bind_hash' => hash_hmac('sha256', $bind, self::getTdSecret()),
                'mode' => $mode,
                'exp' => time() + $s['pow_2fa_ttl'] * 60,
                'att' => 0,
                'ip' => $ip,
                'rem' => (isset($_POST['rememberMe']) && $_POST['rememberMe'] == 1) ? 1 : 0,
                'red' => isset($_POST['redirect']) ? substr((string)$_POST['redirect'], 0, 500) : '',
                'sent' => time(),
                'rs' => 0,
            );

            if (!self::sendCodeMail($email, $username, $code, (int)$s['pow_2fa_ttl'], $ip, $mode)) {
                // Fail-open: never lock operators out because of broken SMTP
                erLhcoreClassPowCaptcha::recordAttempt('login_action', true, 'two_factor_mail_failed', $diff, $username);
                return false;
            }

            self::savePending($token, $state);
            erLhcoreClassPowCaptcha::recordAttempt('login_action', true, 'two_factor_code_sent', $diff, $username);

            // Remove the freshly created session: the user is NOT logged in until the code is verified
            $currentUser->logout();

            // Set HttpOnly binding cookie so mobile IP changes during code entry do not break verification
            if (!headers_sent()) {
                setcookie(self::PENDING_COOKIE_NAME, $bind, array(
                    'expires' => time() + $s['pow_2fa_ttl'] * 60,
                    'path' => '/',
                    'secure' => erLhcoreClassPowCaptcha::isHttps(),
                    'httponly' => true,
                    'samesite' => 'Lax',
                ));
                $_COOKIE[self::PENDING_COOKIE_NAME] = $bind;
            }

            if (strpos((string)($_SERVER['REQUEST_URI'] ?? ''), 'external_request') !== false) {
                $url = erLhcoreClassSystem::getHost() . erLhcoreClassDesign::baseurl('powcaptcha/twofactor') . '/' . $token;
                echo json_encode(array('success' => false, 'result' => '<div class="alert alert-info">Two-factor verification required: <a target="_blank" href="' . htmlspecialchars($url) . '">continue here</a>.</div>'));
                exit;
            }

            // logout() destroyed the PHP session: start a new one so the login form gets a valid CSRF token
            if (session_status() !== PHP_SESSION_ACTIVE) {
                @session_start();
            }

            if (is_object($tpl) && method_exists($tpl, 'set')) {
                // Pop-up on the same login page (rendered by lhkernel/recaptcha.tpl.php override)
                $tpl->set('pow_2fa_token', $token);
                $tpl->set('pow_2fa_masked', self::maskEmail($email));
                $tpl->set('pow_2fa_ttl', (int)$s['pow_2fa_ttl']);
                $tpl->set('pow_2fa_mode', $mode);
                $tpl->set('pow_2fa_device_ttl', (int)$s['pow_2fa_device_ttl']);
                return true;
            }

            erLhcoreClassModule::redirect('powcaptcha/twofactor', '/' . $token);
            exit;
        } catch (\Throwable $e) {
            error_log('lhc_powcaptcha two_factor_failed: ' . $e->getMessage());
            return false;
        }
    }

    public static function getPending(string $token): ?array
    {
        if (!preg_match('/^[a-f0-9]{32}$/', $token)) {
            return null;
        }
        $all = self::loadPending();
        if (!isset($all[$token]) || !is_array($all[$token]) || $all[$token]['exp'] < time()) {
            return null;
        }
        return $all[$token];
    }

    /** @return array|null state on success; null on failure with $err = expired|locked|wrong|ip */
    public static function verify(string $token, string $code, ?string &$err = null): ?array
    {
        $state = self::getPending($token);
        if ($state === null) {
            $err = 'expired';
            return null;
        }

        $mode = isset($state['mode']) ? (string)$state['mode'] : 'ip';
        if ($mode === 'ip') {
            if ($state['ip'] !== erLhcoreClassPowCaptcha::getClientIp()) {
                $err = 'ip';
                return null;
            }
        } elseif (!empty($state['bind_hash'])) {
            $bindCookie = isset($_COOKIE[self::PENDING_COOKIE_NAME]) ? (string)$_COOKIE[self::PENDING_COOKIE_NAME] : '';
            if ($bindCookie === '' || !hash_equals((string)$state['bind_hash'], hash_hmac('sha256', $bindCookie, self::getTdSecret()))) {
                $err = 'expired';
                return null;
            }
        }

        if ($state['att'] >= erLhcoreClassPowCaptcha::getRecaptchaSettings()['pow_2fa_attempts']) {
            self::deletePending($token);
            self::clearCookie(self::PENDING_COOKIE_NAME);
            $err = 'locked';
            return null;
        }

        $code = preg_replace('/\D/', '', $code);
        if (strlen($code) === 6 && hash_equals($state['hash'], self::hashCode($code, $token))) {
            self::deletePending($token);
            self::clearCookie(self::PENDING_COOKIE_NAME);
            return $state;
        }

        $state['att']++;
        self::savePending($token, $state);
        $err = 'wrong';
        return null;
    }

    public static function resend(string $token, ?string &$err = null): bool
    {
        $state = self::getPending($token);
        if ($state === null) {
            $err = 'expired';
            return false;
        }
        if ($state['rs'] >= self::MAX_RESENDS || time() - $state['sent'] < self::RESEND_COOLDOWN) {
            $err = 'cooldown';
            return false;
        }

        $user = erLhcoreClassModelUser::fetch((int)$state['uid']);
        if (!($user instanceof erLhcoreClassModelUser)) {
            $err = 'expired';
            return false;
        }

        $s = erLhcoreClassPowCaptcha::getRecaptchaSettings();
        $mode = isset($state['mode']) ? (string)$state['mode'] : self::getMode($s);
        $code = self::generateCode();
        if (!self::sendCodeMail((string)$user->email, (string)$user->username, $code, (int)$s['pow_2fa_ttl'], (string)$state['ip'], $mode)) {
            $err = 'mail';
            return false;
        }

        $state['hash'] = self::hashCode($code, $token);
        $state['exp'] = time() + $s['pow_2fa_ttl'] * 60;
        $state['sent'] = time();
        $state['rs']++;
        self::savePending($token, $state);
        return true;
    }

    public static function failedAttempt(array $state): void
    {
        erLhcoreClassModelUserLogin::logUserAction(array(
            'type' => erLhcoreClassModelUserLogin::TYPE_LOGIN_ATTEMPT,
            'user_id' => (int)$state['uid'],
            'msg' => 'Failed two-factor code. WEB'
        ));
    }

    /** Completes the login after a correct code. */
    public static function finalizeLogin(array $state, bool $trustDevice = false, string $spkiB64 = '', ?bool &$enrolled = null): bool
    {
        $enrolled = false;
        $cu = erLhcoreClassUser::instance();
        if (!$cu->setLoggedUser((int)$state['uid'], !empty($state['rem']))) {
            return false;
        }

        $ip = erLhcoreClassPowCaptcha::getClientIp();
        if ($ip === '') {
            $ip = (string)$state['ip'];
        }

        if ($ip !== '') {
            erLhcoreClassPowCaptcha::rememberIp((int)$state['uid'], $ip);
        }

        $userData = $cu->getUserData();
        $s = erLhcoreClassPowCaptcha::getRecaptchaSettings();

        if ($trustDevice && self::isDeviceMode($s) && $spkiB64 !== '') {
            $selector = self::enrollTrustedDevice($userData, $spkiB64, $ip, $s);
            $enrolled = ($selector !== null);
        }

        // v1.5.7: issue IP-independent persistent login cookie when enabled
        erLhcoreClassPowPersistentLogin::maybeIssue($cu, $ip, !empty($state['rem']));

        erLhcoreClassPowCaptcha::recordAttempt('login_action', true, 'two_factor_ok', erLhcoreClassPowCaptcha::getEffectiveDifficulty($s, $ip), (string)$userData->username);

        if ((int)$s['pow_new_ip_alert'] === 1 && $ip !== '') {
            erLhcoreClassPowCaptcha::sendNewIpNotificationEmail((string)$userData->email, (string)$userData->username, $ip);
        }

        erLhcoreClassModelUserLogin::logUserAction(array(
            'type' => erLhcoreClassModelUserLogin::TYPE_LOGGED,
            'user_id' => $cu->getUserID(),
            'msg' => $enrolled ? 'Logged in successfully (two-factor, device trusted). WEB' : 'Logged in successfully (two-factor). WEB'
        ));

        $userData->llogin = time();
        $userData->force_logout = 0;
        $userData->updateThis(array('update' => array('llogin', 'force_logout')));

        return true;
    }

    /** JSON API used by the pop-up on the login page and enhanced standalone 2FA page. */
    public static function handleAjax(string $token, array $post): array
    {
        try {
            return self::handleAjaxInner($token, $post);
        } catch (\Throwable $e) {
            error_log('lhc_powcaptcha two_factor_ajax_failed: ' . $e->getMessage() . ' @ ' . basename($e->getFile()) . ':' . $e->getLine());
            return array('success' => false, 'error' => 'Server error: ' . $e->getMessage());
        }
    }

    private static function handleAjaxInner(string $token, array $post): array
    {
        $t = erTranslationClassLhTranslation::getInstance();
        $state = self::getPending($token);

        if ($state === null) {
            return array('success' => false, 'fatal' => true, 'error' => $t->getTranslation('pow/twofactor', 'This verification has expired or is no longer valid. Please login again.'));
        }

        if (isset($post['do']) && $post['do'] === 'resend') {
            $err = null;
            if (self::resend($token, $err)) {
                return array('success' => false, 'info' => $t->getTranslation('pow/twofactor', 'A new code has been sent.'));
            }
            if ($err === 'cooldown') {
                return array('success' => false, 'error' => $t->getTranslation('pow/twofactor', 'Please wait a minute before requesting another code.'));
            }
            return array('success' => false, 'fatal' => true, 'error' => $t->getTranslation('pow/twofactor', 'Could not send the code. Please login again.'));
        }

        $err = null;
        $ok = self::verify($token, isset($post['code']) ? (string)$post['code'] : '', $err);

        if ($ok !== null) {
            $trustDevice = isset($post['td_trust']) && (string)$post['td_trust'] === '1';
            $spkiB64 = isset($post['td_pubkey']) ? trim((string)$post['td_pubkey']) : '';
            $enrolled = false;

            if (!self::finalizeLogin($ok, $trustDevice, $spkiB64, $enrolled)) {
                return array('success' => false, 'fatal' => true, 'error' => $t->getTranslation('pow/twofactor', 'Could not send the code. Please login again.'));
            }
            $redirect = $ok['red'] !== '' ? (string)base64_decode($ok['red']) : '';
            if ($redirect === '' || !erLhcoreClassUserUtils::isValidRedirectPath($redirect)) {
                $redirect = '/';
            }
            return array(
                'success' => true,
                'redirect' => erLhcoreClassDesign::baseurl($redirect),
                'td_enrolled' => $enrolled,
            );
        }

        if ($err === 'wrong') {
            self::failedAttempt($state);
            return array('success' => false, 'error' => $t->getTranslation('pow/twofactor', 'Incorrect code.'));
        }

        return array('success' => false, 'fatal' => true, 'error' => $t->getTranslation('pow/twofactor', 'This verification has expired or is no longer valid. Please login again.'));
    }

    // ------------------------------------------------------------------
    // Trusted Device Verification, Enrollment, Rotation & Management
    // ------------------------------------------------------------------

    private static function verifyTrustedDevice($user, string $ip, array $settings): bool
    {
        $rawCookie = isset($_COOKIE[self::TD_COOKIE_NAME]) ? (string)$_COOKIE[self::TD_COOKIE_NAME] : '';
        if ($rawCookie === '' || !preg_match('/^([a-f0-9]{32})\.([a-f0-9]{64})$/', $rawCookie, $m)) {
            return false;
        }

        $selector = $m[1];
        $validator = $m[2];
        $uid = (int)$user->id;
        $username = (string)$user->username;
        $diff = erLhcoreClassPowCaptcha::getEffectiveDifficulty($settings, $ip);

        $all = self::loadTrustedDevices();
        $now = time();

        if (!isset($all[$selector]) || !is_array($all[$selector])) {
            self::clearCookie(self::TD_COOKIE_NAME);
            return false;
        }

        $entry = $all[$selector];

        // Expired or belongs to another account
        if (empty($entry['expires_at']) || (int)$entry['expires_at'] < $now) {
            unset($all[$selector]);
            self::writeTrustedDevices($all);
            self::clearCookie(self::TD_COOKIE_NAME);
            return false;
        }

        if ((int)($entry['uid'] ?? 0) !== $uid) {
            return false;
        }

        // Changing password automatically invalidates all trusted devices for that user
        $expectedPwTag = self::computePasswordTag($user);
        if ($expectedPwTag !== '' && !empty($entry['pw_tag']) && !hash_equals((string)$entry['pw_tag'], $expectedPwTag)) {
            unset($all[$selector]);
            self::writeTrustedDevices($all);
            self::clearCookie(self::TD_COOKIE_NAME);
            erLhcoreClassPowCaptcha::recordAttempt('login_action', false, 'two_factor_td_revoked', $diff, $username);
            return false;
        }

        // Verify rotating validator (mismatch indicates cookie replay/theft -> revoke immediately)
        $providedHash = self::hashValidator($validator, $selector);
        if (!isset($entry['val_hash']) || !hash_equals((string)$entry['val_hash'], $providedHash)) {
            unset($all[$selector]);
            self::writeTrustedDevices($all);
            self::clearCookie(self::TD_COOKIE_NAME);
            erLhcoreClassPowCaptcha::recordAttempt('login_action', false, 'two_factor_td_replay_revoked', $diff, $username);
            error_log('lhc_powcaptcha td_replay_revoked user_id:' . $uid . ' selector:' . substr($selector, 0, 8));
            return false;
        }

        // Verify non-exportable Web Crypto ECDSA P-256 signature against a single-use session-bound challenge
        $challenge = isset($_POST['pow_td_challenge']) ? trim((string)$_POST['pow_td_challenge']) : '';
        $sigB64 = isset($_POST['pow_td_sig']) ? trim((string)$_POST['pow_td_sig']) : '';

        if (!self::verifyDeviceSignature($challenge, $sigB64, (string)($entry['pub_b64'] ?? ''))) {
            // Cookie alone without matching device private key (stolen cookie or cleared IndexedDB)
            unset($all[$selector]);
            self::writeTrustedDevices($all);
            self::clearCookie(self::TD_COOKIE_NAME);
            erLhcoreClassPowCaptcha::recordAttempt('login_action', false, 'two_factor_td_sig_failed', $diff, $username);
            error_log('lhc_powcaptcha td_sig_failed user_id:' . $uid . ' selector:' . substr($selector, 0, 8));
            return false;
        }

        // Rotate validator on every successful trusted-device login (IP may change freely)
        $newValidator = bin2hex(random_bytes(32));
        $ua = self::getSanitizedUa();

        $entry['val_hash'] = self::hashValidator($newValidator, $selector);
        $entry['last_used_at'] = $now;
        $entry['rotated_at'] = $now;
        $entry['last_ip'] = $ip;
        $entry['ua'] = substr($ua, 0, 120);
        $entry['label'] = self::parseDeviceLabel($ua);

        $all[$selector] = $entry;
        self::writeTrustedDevices($all);
        self::setTrustedDeviceCookie($selector, $newValidator, (int)$entry['expires_at']);

        erLhcoreClassPowCaptcha::recordAttempt('login_action', true, 'two_factor_td_ok', $diff, $username);
        return true;
    }

    private static function verifyDeviceSignature(string $challenge, string $sigB64, string $pubB64): bool
    {
        if ($challenge === '' || $sigB64 === '' || $pubB64 === '' || strlen($challenge) > 1024 || strlen($sigB64) > 256) {
            return false;
        }

        if (session_status() !== PHP_SESSION_ACTIVE) {
            return false;
        }

        $sessionCtx = isset($_SESSION['lhc_pow_td_ctx']) ? (string)$_SESSION['lhc_pow_td_ctx'] : '';
        if ($sessionCtx === '') {
            return false;
        }

        // Consume session binding immediately (single-use)
        unset($_SESSION['lhc_pow_td_ctx']);

        $parts = explode('.', $challenge, 2);
        if (count($parts) !== 2 || !preg_match('/^[a-f0-9]{64}$/', $parts[1])) {
            return false;
        }

        $expectedHmac = hash_hmac('sha256', $parts[0], self::getTdSecret());
        if (!hash_equals($expectedHmac, $parts[1])) {
            return false;
        }

        $payload = json_decode(self::base64UrlDecode($parts[0]), true);
        if (!is_array($payload) || empty($payload['e']) || empty($payload['t']) || empty($payload['c'])) {
            return false;
        }

        $now = time();
        if ((int)$payload['e'] < $now || (int)$payload['t'] > $now + 30) {
            return false;
        }

        if ((int)$payload['e'] - (int)$payload['t'] > self::TD_CHALLENGE_TTL + 30) {
            return false;
        }

        $expectedCtxHash = hash_hmac('sha256', $sessionCtx, self::getTdSecret());
        if (!hash_equals($expectedCtxHash, (string)$payload['c'])) {
            return false;
        }

        // Replay protection (session + APCu)
        $chalHash = hash('sha256', $challenge);
        if (!isset($_SESSION['lhc_pow_td_used']) || !is_array($_SESSION['lhc_pow_td_used'])) {
            $_SESSION['lhc_pow_td_used'] = array();
        }
        foreach ($_SESSION['lhc_pow_td_used'] as $k => $exp) {
            if ((int)$exp < $now) {
                unset($_SESSION['lhc_pow_td_used'][$k]);
            }
        }
        if (isset($_SESSION['lhc_pow_td_used'][$chalHash])) {
            return false;
        }
        if (erLhcoreClassPowCaptcha::isApcuAvailable() && function_exists('apcu_add')) {
            $apcuKey = 'lhc_pow_td_u_' . $chalHash;
            if (!apcu_add($apcuKey, 1, self::TD_CHALLENGE_TTL + 30)) {
                return false;
            }
        }
        $_SESSION['lhc_pow_td_used'][$chalHash] = (int)$payload['e'];
        if (count($_SESSION['lhc_pow_td_used']) > self::TD_REPLAY_MAX_ENTRIES) {
            asort($_SESSION['lhc_pow_td_used'], SORT_NUMERIC);
            $_SESSION['lhc_pow_td_used'] = array_slice($_SESSION['lhc_pow_td_used'], -self::TD_REPLAY_MAX_ENTRIES, null, true);
        }

        $pem = self::spkiBase64ToPem($pubB64);
        if ($pem === null) {
            return false;
        }

        $rawSig = base64_decode($sigB64, true);
        if ($rawSig === false) {
            return false;
        }

        $derSig = self::p1363ToDer($rawSig);
        if ($derSig === null) {
            return false;
        }

        $signedData = 'lhc_pow_td|' . $challenge;
        $ok = @openssl_verify($signedData, $derSig, $pem, OPENSSL_ALGO_SHA256);
        return ($ok === 1);
    }

    public static function enrollTrustedDevice($user, string $spkiB64, string $ip, ?array $settings = null): ?string
    {
        if (!is_object($user) || empty($user->id) || !function_exists('openssl_pkey_get_public')) {
            return null;
        }

        $pem = self::spkiBase64ToPem($spkiB64);
        if ($pem === null) {
            return null;
        }

        if ($settings === null) {
            $settings = erLhcoreClassPowCaptcha::getRecaptchaSettings();
        }

        $uid = (int)$user->id;
        $days = max(1, min(365, (int)$settings['pow_2fa_device_ttl']));
        $now = time();
        $expiresAt = $now + ($days * 86400);

        $selector = bin2hex(random_bytes(16));
        $validator = bin2hex(random_bytes(32));
        $ua = self::getSanitizedUa();

        $all = self::loadTrustedDevices();

        // Remove expired entries first
        foreach ($all as $sel => $item) {
            if (!is_array($item) || empty($item['expires_at']) || (int)$item['expires_at'] < $now) {
                unset($all[$sel]);
            }
        }

        // Enforce per-user device limit (drop oldest last_used_at)
        $userSelectors = array();
        foreach ($all as $sel => $item) {
            if ((int)($item['uid'] ?? 0) === $uid) {
                $userSelectors[$sel] = (int)($item['last_used_at'] ?? 0);
            }
        }
        if (count($userSelectors) >= self::TD_MAX_PER_USER) {
            asort($userSelectors, SORT_NUMERIC);
            while (count($userSelectors) >= self::TD_MAX_PER_USER) {
                $drop = array_key_first($userSelectors);
                unset($userSelectors[$drop], $all[$drop]);
            }
        }

        $all[$selector] = array(
            'uid' => $uid,
            'val_hash' => self::hashValidator($validator, $selector),
            'pub_b64' => $spkiB64,
            'pw_tag' => self::computePasswordTag($user),
            'label' => self::parseDeviceLabel($ua),
            'ua' => substr($ua, 0, 120),
            'created_at' => $now,
            'last_used_at' => $now,
            'rotated_at' => $now,
            'last_ip' => $ip,
            'expires_at' => $expiresAt,
        );

        self::writeTrustedDevices($all);
        self::setTrustedDeviceCookie($selector, $validator, $expiresAt);

        $diff = erLhcoreClassPowCaptcha::getEffectiveDifficulty($settings, $ip);
        erLhcoreClassPowCaptcha::recordAttempt('login_action', true, 'two_factor_td_enrolled', $diff, (string)$user->username);

        return $selector;
    }

    public static function revokeTrustedDevice(string $selector): bool
    {
        if (!preg_match('/^[a-f0-9]{32}$/', $selector)) {
            return false;
        }
        $all = self::loadTrustedDevices();
        if (isset($all[$selector])) {
            unset($all[$selector]);
            self::writeTrustedDevices($all);
            return true;
        }
        return false;
    }

    public static function clearTrustedDevices(): void
    {
        try {
            $stmt = \ezcDbInstance::get()->prepare('DELETE FROM `lh_chat_config` WHERE `identifier` = :id');
            $stmt->bindValue(':id', self::TD_IDENTIFIER);
            $stmt->execute();
        } catch (\Throwable $e) {
            error_log('lhc_powcaptcha clear_td_failed: ' . $e->getMessage());
        }
    }

    public static function getTrustedDevicesList(): array
    {
        $all = self::loadTrustedDevices();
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

    public static function countTrustedDevices(): int
    {
        return count(self::loadTrustedDevices());
    }

    public static function countTrustedDeviceUsers(): int
    {
        $uids = array();
        foreach (self::loadTrustedDevices() as $item) {
            if (is_array($item) && isset($item['uid'])) {
                $uids[(int)$item['uid']] = true;
            }
        }
        return count($uids);
    }

    public static function maskEmail(string $email): string
    {
        $p = explode('@', $email, 2);
        if (count($p) !== 2) {
            return '***';
        }
        return substr($p[0], 0, 1) . str_repeat('*', max(2, strlen($p[0]) - 1)) . '@' . $p[1];
    }

    // ------------------------------------------------------------------
    // Cryptography & Cookie Helpers
    // ------------------------------------------------------------------

    private static function getTdSecret(): string
    {
        $secret = (string)erConfigClassLhConfig::getInstance()->getSetting('site', 'secrethash');
        return hash('sha256', $secret . '|lhcpow_td_v1');
    }

    private static function hashValidator(string $validator, string $selector): string
    {
        return hash_hmac('sha256', $validator, self::getTdSecret() . '|val|' . $selector);
    }

    private static function computePasswordTag($user): string
    {
        if (!is_object($user) || !isset($user->password) || (string)$user->password === '') {
            return '';
        }
        return substr(hash_hmac('sha256', (string)$user->password, self::getTdSecret()), 0, 16);
    }

    private static function setTrustedDeviceCookie(string $selector, string $validator, int $expiresAt): void
    {
        $val = $selector . '.' . $validator;
        if (!headers_sent()) {
            setcookie(self::TD_COOKIE_NAME, $val, array(
                'expires' => $expiresAt,
                'path' => '/',
                'secure' => erLhcoreClassPowCaptcha::isHttps(),
                'httponly' => true,
                'samesite' => 'Lax',
            ));
        }
        $_COOKIE[self::TD_COOKIE_NAME] = $val;
    }

    private static function clearCookie(string $name): void
    {
        if (!headers_sent()) {
            setcookie($name, '', array(
                'expires' => time() - 3600,
                'path' => '/',
                'secure' => erLhcoreClassPowCaptcha::isHttps(),
                'httponly' => true,
                'samesite' => 'Lax',
            ));
        }
        unset($_COOKIE[$name]);
    }

    private static function spkiBase64ToPem(string $spkiB64): ?string
    {
        $der = base64_decode($spkiB64, true);
        if ($der === false || strlen($der) < 60 || strlen($der) > 200) {
            return null;
        }
        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
        $key = @openssl_pkey_get_public($pem);
        if ($key === false) {
            return null;
        }
        $details = @openssl_pkey_get_details($key);
        if (
            !is_array($details)
            || !isset($details['type'], $details['ec']['curve_name'])
            || $details['type'] !== OPENSSL_KEYTYPE_EC
            || !in_array($details['ec']['curve_name'], array('prime256v1', 'secp256r1'), true)
        ) {
            return null;
        }
        return $pem;
    }

    private static function p1363ToDer(string $sig): ?string
    {
        if (strlen($sig) !== 64) {
            return null;
        }
        $r = self::asn1Int(substr($sig, 0, 32));
        $s = self::asn1Int(substr($sig, 32, 32));
        $seq = $r . $s;
        return "\x30" . self::asn1Len(strlen($seq)) . $seq;
    }

    private static function asn1Int(string $bytes): string
    {
        $bytes = ltrim($bytes, "\x00");
        if ($bytes === '') {
            $bytes = "\x00";
        }
        if (ord($bytes[0]) & 0x80) {
            $bytes = "\x00" . $bytes;
        }
        return "\x02" . self::asn1Len(strlen($bytes)) . $bytes;
    }

    private static function asn1Len(int $len): string
    {
        if ($len < 0x80) {
            return chr($len);
        }
        $out = '';
        while ($len > 0) {
            $out = chr($len & 0xff) . $out;
            $len >>= 8;
        }
        return chr(0x80 | strlen($out)) . $out;
    }

    private static function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    private static function base64UrlDecode(string $data): string
    {
        $rem = strlen($data) % 4;
        if ($rem > 0) {
            $data .= str_repeat('=', 4 - $rem);
        }
        return (string)base64_decode(strtr($data, '-_', '+/'));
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

    // ------------------------------------------------------------------
    // Existing Code / Mail / Pending State Helpers
    // ------------------------------------------------------------------

    private static function generateCode(): string
    {
        return str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
    }

    private static function hashCode(string $code, string $token): string
    {
        $secret = (string)erConfigClassLhConfig::getInstance()->getSetting('site', 'secrethash');
        return hash_hmac('sha256', $code, $secret . '|2fa|' . $token);
    }

    private static function sendCodeMail(string $to, string $username, string $code, int $ttl, string $ip, string $mode = 'device'): bool
    {
        $t = erTranslationClassLhTranslation::getInstance();
        $ua = substr(self::getSanitizedUa(), 0, 160) ?: '-';
        $subject = $t->getTranslation('pow/twofactor', 'Your verification code') . ': ' . $code;

        if ($mode === 'ip') {
            $intro = $t->getTranslation('pow/twofactor', 'Hello %s, someone entered your correct password from a new IP address. Enter this code to finish signing in:');
        } elseif ($mode === 'device_or_ip') {
            $intro = $t->getTranslation('pow/twofactor', 'Hello %s, someone entered your correct password from a new device or IP address. Enter this code to finish signing in:');
        } else {
            $intro = $t->getTranslation('pow/twofactor', 'Hello %s, someone entered your correct password from a new device. Enter this code to finish signing in:');
        }

        $html = '<p>' . sprintf($intro, '<b>' . erLhcoreClassPowMail::esc($username) . '</b>') . '</p>'
            . erLhcoreClassPowMail::codeBox($code)
            . '<p>' . sprintf($t->getTranslation('pow/twofactor', 'The code is valid for %d minutes.'), $ttl) . '</p>'
            . erLhcoreClassPowMail::infoTable(array(
                $t->getTranslation('pow/twofactor', 'IP address') => $ip !== '' ? $ip : '-',
                $t->getTranslation('pow/twofactor', 'Date & time') => date('Y-m-d H:i:s T'),
                $t->getTranslation('pow/twofactor', 'Browser') => $ua,
            ))
            . '<p style="color:#c53030;">' . $t->getTranslation('pow/twofactor', 'If this was not you, do not share the code and change your password immediately.') . '</p>';

        $text = $t->getTranslation('pow/twofactor', 'Your verification code') . ': ' . $code . "\n" . sprintf($t->getTranslation('pow/twofactor', 'The code is valid for %d minutes.'), $ttl) . "\nIP: " . ($ip !== '' ? $ip : '-');

        return erLhcoreClassPowCaptcha::sendMail($to, $subject, $text, erLhcoreClassPowMail::layout($subject, $html, $t->getTranslation('pow/twofactor', 'Your verification code') . ': ' . $code));
    }

    private static function loadTrustedDevices(): array
    {
        try {
            $stmt = \ezcDbInstance::get()->prepare('SELECT `value` FROM `lh_chat_config` WHERE `identifier` = :id');
            $stmt->bindValue(':id', self::TD_IDENTIFIER);
            $stmt->execute();
            $raw = $stmt->fetchColumn();
            $decoded = is_string($raw) ? json_decode($raw, true) : null;
            return is_array($decoded) ? $decoded : array();
        } catch (\Throwable $e) {
            return array();
        }
    }

    private static function writeTrustedDevices(array $all): void
    {
        try {
            $now = time();
            foreach ($all as $k => $v) {
                if (!is_array($v) || empty($v['expires_at']) || (int)$v['expires_at'] < $now) {
                    unset($all[$k]);
                }
            }

            if (count($all) > self::TD_MAX_TOTAL) {
                uasort($all, fn($a, $b) => ($a['last_used_at'] ?? 0) <=> ($b['last_used_at'] ?? 0));
                $all = array_slice($all, -self::TD_MAX_TOTAL, null, true);
            }

            $json = json_encode($all);
            while ($json !== false && strlen($json) > self::TD_MAX_BYTES && count($all) > 1) {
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
            $stmt->bindValue(':id', self::TD_IDENTIFIER);
            $stmt->bindValue(':v', $json);
            $stmt->bindValue(':v2', $json);
            $stmt->execute();
        } catch (\Throwable $e) {
            error_log('lhc_powcaptcha write_td_failed: ' . $e->getMessage());
        }
    }

    private static function loadPending(): array
    {
        try {
            $stmt = \ezcDbInstance::get()->prepare('SELECT `value` FROM `lh_chat_config` WHERE `identifier` = :id');
            $stmt->bindValue(':id', self::PENDING_IDENTIFIER);
            $stmt->execute();
            $raw = $stmt->fetchColumn();
            $decoded = is_string($raw) ? json_decode($raw, true) : null;
            return is_array($decoded) ? $decoded : array();
        } catch (\Throwable $e) {
            return array();
        }
    }

    private static function savePending(string $token, array $state): void
    {
        $all = self::loadPending();
        $now = time();
        foreach ($all as $k => $v) {
            if (!is_array($v) || !isset($v['exp']) || $v['exp'] < $now) {
                unset($all[$k]);
            }
        }
        $all[$token] = $state;
        if (count($all) > self::MAX_PENDING) {
            $all = array_slice($all, -self::MAX_PENDING, null, true);
        }
        self::writePending($all);
    }

    private static function deletePending(string $token): void
    {
        $all = self::loadPending();
        unset($all[$token]);
        self::writePending($all);
    }

    private static function writePending(array $all): void
    {
        try {
            $stmt = \ezcDbInstance::get()->prepare(
                "INSERT INTO `lh_chat_config` (`identifier`, `value`, `type`, `explain`, `hidden`) VALUES (:id, :v, 0, '', 1) " .
                "ON DUPLICATE KEY UPDATE `value` = :v2"
            );
            $json = json_encode($all);
            $stmt->bindValue(':id', self::PENDING_IDENTIFIER);
            $stmt->bindValue(':v', $json);
            $stmt->bindValue(':v2', $json);
            $stmt->execute();
        } catch (\Throwable $e) {
            error_log('lhc_powcaptcha write_pending_failed: ' . $e->getMessage());
        }
    }
}
