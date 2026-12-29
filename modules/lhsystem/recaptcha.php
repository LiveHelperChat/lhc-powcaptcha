<?php

$tpl = erLhcoreClassTemplate::getInstance('lhsystem/recaptcha.tpl.php');

$rcData = erLhcoreClassModelChatConfig::fetch('recaptcha_data');
$data = erLhcoreClassPowCaptcha::getRecaptchaSettings();

if (isset($_POST['StoreRecaptchaSettings'])) {
    $definition = array(
        'provider' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'unsafe_raw'
        ),
        'site_key' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'unsafe_raw'
        ),
        'secret_key' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'unsafe_raw'
        ),
        'turnstile_site_key' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'unsafe_raw'
        ),
        'turnstile_secret_key' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'unsafe_raw'
        ),
        'pow_difficulty' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'int'
        ),
        'pow_ttl' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'int'
        ),
        'pow_allowed_actions' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'unsafe_raw'
        ),
        'pow_honeypot' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'boolean'
        ),
        'pow_adaptive' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'boolean'
        ),
        'pow_adaptive_max_bonus' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'int'
        ),
        'pow_cred_penalty' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'boolean'
        ),
        'pow_cred_penalty_hours' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'int'
        ),
        'pow_new_ip_alert' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'boolean'
        ),
        'pow_new_ip_email' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'unsafe_raw'
        ),
        'pow_2fa' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'boolean'
        ),
        'pow_2fa_mode' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'unsafe_raw'
        ),
        'pow_2fa_device_ttl' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'int'
        ),
        'pow_2fa_ttl' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'int'
        ),
        'pow_2fa_attempts' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'int'
        ),
        'pow_2fa_ip_ttl' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'int'
        ),
        'pow_log_retention_days' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'int'
        ),
        'pow_max_difficulty' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'int'
        ),
        'pow_html_mail' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'boolean'
        ),
        'pow_clear_loginhistory' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'boolean'
        ),
        'pow_loginhistory_retention_days' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'int'
        ),
        'pow_persistent_login' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'boolean'
        ),
        'pow_persistent_login_days' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'int'
        ),
        'pow_persistent_login_require_remember' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'boolean'
        ),
        'enabled' => new ezcInputFormDefinitionElement(
            ezcInputFormDefinitionElement::OPTIONAL, 'boolean'
        )
    );

    if (!isset($_POST['csfr_token']) || !$currentUser->validateCSFRToken($_POST['csfr_token'])) {
        erLhcoreClassModule::redirect('system/recaptcha');
        exit;
    }

    $form = new ezcInputForm(INPUT_POST, $definition);

    if ($form->hasValidData('provider') && in_array($form->provider, array('google', 'turnstile', 'pow'))) {
        $data['provider'] = $form->provider;
    } else {
        $data['provider'] = 'google';
    }

    if ($form->hasValidData('site_key')) {
        $data['site_key'] = trim($form->site_key);
    } else {
        $data['site_key'] = '';
    }

    if ($form->hasValidData('secret_key') && $form->secret_key != '') {
        $data['secret_key'] = trim($form->secret_key);
    }

    if ($form->hasValidData('turnstile_site_key')) {
        $data['turnstile_site_key'] = trim($form->turnstile_site_key);
    } else {
        $data['turnstile_site_key'] = '';
    }

    if ($form->hasValidData('turnstile_secret_key') && $form->turnstile_secret_key != '') {
        $data['turnstile_secret_key'] = trim($form->turnstile_secret_key);
    }

    $data['pow_difficulty'] = ($form->hasValidData('pow_difficulty')) ? max(12, min(22, (int)$form->pow_difficulty)) : 18;
    $data['pow_ttl'] = ($form->hasValidData('pow_ttl')) ? max(60, min(600, (int)$form->pow_ttl)) : 180;
    if ($form->hasValidData('pow_allowed_actions')) {
        $data['pow_allowed_actions'] = erLhcoreClassPowCaptcha::parseAllowedActionsInput(trim((string)$form->pow_allowed_actions));
    } else {
        $data['pow_allowed_actions'] = erLhcoreClassPowCaptcha::getAllowedActions();
    }

    $data['pow_honeypot'] = ($form->hasValidData('pow_honeypot') && $form->pow_honeypot == 1) ? 1 : 0;
    $data['pow_adaptive'] = ($form->hasValidData('pow_adaptive') && $form->pow_adaptive == 1) ? 1 : 0;
    $data['pow_adaptive_max_bonus'] = ($form->hasValidData('pow_adaptive_max_bonus')) ? max(0, min(8, (int)$form->pow_adaptive_max_bonus)) : 4;

    // v1.4.3: 24h credential penalty and new IP email alert
    $data['pow_cred_penalty'] = ($form->hasValidData('pow_cred_penalty') && $form->pow_cred_penalty == 1) ? 1 : 0;
    $data['pow_cred_penalty_hours'] = ($form->hasValidData('pow_cred_penalty_hours')) ? max(1, min(168, (int)$form->pow_cred_penalty_hours)) : 24;

    $data['pow_new_ip_alert'] = ($form->hasValidData('pow_new_ip_alert') && $form->pow_new_ip_alert == 1) ? 1 : 0;
    $data['pow_new_ip_email'] = ($form->hasValidData('pow_new_ip_email')) ? trim((string)$form->pow_new_ip_email) : '';

    $data['pow_2fa'] = ($form->hasValidData('pow_2fa') && $form->pow_2fa == 1) ? 1 : 0;
    if ($form->hasValidData('pow_2fa_mode') && in_array($form->pow_2fa_mode, array('device', 'device_or_ip', 'ip'), true)) {
        $data['pow_2fa_mode'] = (string)$form->pow_2fa_mode;
    } else {
        $data['pow_2fa_mode'] = 'device';
    }
    $data['pow_2fa_device_ttl'] = ($form->hasValidData('pow_2fa_device_ttl')) ? max(1, min(365, (int)$form->pow_2fa_device_ttl)) : 90;
    $data['pow_2fa_ttl'] = ($form->hasValidData('pow_2fa_ttl')) ? max(3, min(30, (int)$form->pow_2fa_ttl)) : 10;
    $data['pow_2fa_attempts'] = ($form->hasValidData('pow_2fa_attempts')) ? max(3, min(10, (int)$form->pow_2fa_attempts)) : 5;
    $data['pow_2fa_ip_ttl'] = ($form->hasValidData('pow_2fa_ip_ttl')) ? max(1, min(12, (int)$form->pow_2fa_ip_ttl)) : 6;
    $data['pow_log_retention_days'] = ($form->hasValidData('pow_log_retention_days')) ? max(0, min(3650, (int)$form->pow_log_retention_days)) : 90;
    $data['pow_max_difficulty'] = ($form->hasValidData('pow_max_difficulty')) ? max(14, min(22, (int)$form->pow_max_difficulty)) : 20;
    $data['pow_html_mail'] = ($form->hasValidData('pow_html_mail') && $form->pow_html_mail == 1) ? 1 : 0;
    $data['pow_clear_loginhistory'] = ($form->hasValidData('pow_clear_loginhistory') && $form->pow_clear_loginhistory == 1) ? 1 : 0;
    $data['pow_loginhistory_retention_days'] = ($form->hasValidData('pow_loginhistory_retention_days')) ? max(0, min(3650, (int)$form->pow_loginhistory_retention_days)) : 90;

    // v1.5.7: persistent operator login (disabled by default, IP-independent)
    $data['pow_persistent_login'] = ($form->hasValidData('pow_persistent_login') && $form->pow_persistent_login == 1) ? 1 : 0;
    $data['pow_persistent_login_days'] = ($form->hasValidData('pow_persistent_login_days')) ? max(1, min(365, (int)$form->pow_persistent_login_days)) : 365;
    $data['pow_persistent_login_require_remember'] = ($form->hasValidData('pow_persistent_login_require_remember') && $form->pow_persistent_login_require_remember == 1) ? 1 : 0;

    if ($form->hasValidData('enabled') && $form->enabled == 1) {
        $data['enabled'] = 1;
    } else {
        $data['enabled'] = 0;
    }

    $rcData->value = serialize($data);
    $rcData->saveThis();

    erLhcoreClassPowCaptcha::pruneLoginHistory(true);

    $CacheManager = erConfigClassLhCacheConfig::getInstance();
    $CacheManager->expireCache(true);

    $tpl->set('updated', 'done');
}

if (isset($_POST['ClearPowAttemptLog'])) {
    if (!isset($_POST['csfr_token']) || !$currentUser->validateCSFRToken($_POST['csfr_token'])) {
        erLhcoreClassModule::redirect('system/recaptcha');
        exit;
    }

    erLhcoreClassPowCaptcha::clearAttemptLog();
    $tpl->set('log_cleared', true);
}

// v1.4.3: Remove individual IP from limited list
if (isset($_POST['RemoveIpRestriction'])) {
    if (!isset($_POST['csfr_token']) || !$currentUser->validateCSFRToken($_POST['csfr_token'])) {
        erLhcoreClassModule::redirect('system/recaptcha');
        exit;
    }

    $ipToRemove = isset($_POST['ip']) ? trim((string)$_POST['ip']) : '';
    if ($ipToRemove !== '') {
        erLhcoreClassPowCaptcha::removeIpPenalty($ipToRemove);
        $tpl->set('ip_removed', $ipToRemove);
    }
}

// v1.4.3: Clear all limited IPs
if (isset($_POST['ClearAllIpRestrictions'])) {
    if (!isset($_POST['csfr_token']) || !$currentUser->validateCSFRToken($_POST['csfr_token'])) {
        erLhcoreClassModule::redirect('system/recaptcha');
        exit;
    }

    erLhcoreClassPowCaptcha::clearAllIpPenalties();
    $tpl->set('all_ips_cleared', true);
}

// Remove individual known IP from 2FA recognized list
if (isset($_POST['RemoveKnownIp'])) {
    if (!isset($_POST['csfr_token']) || !$currentUser->validateCSFRToken($_POST['csfr_token'])) {
        erLhcoreClassModule::redirect('system/recaptcha');
        exit;
    }

    $userId = isset($_POST['user_id']) ? (int)$_POST['user_id'] : 0;
    $ipToRemove = isset($_POST['ip']) ? trim((string)$_POST['ip']) : '';

    if ($userId > 0 && $ipToRemove !== '') {
        erLhcoreClassPowCaptcha::removeKnownIp($userId, $ipToRemove);
        $tpl->set('known_ip_removed', $ipToRemove);
    }
}

// v1.5.0: forget all known IPs (every operator gets the 2FA code again at next login)
if (isset($_POST['ResetKnownIps'])) {
    if (!isset($_POST['csfr_token']) || !$currentUser->validateCSFRToken($_POST['csfr_token'])) {
        erLhcoreClassModule::redirect('system/recaptcha');
        exit;
    }

    erLhcoreClassPowCaptcha::clearKnownIps();
    $tpl->set('known_ips_cleared', true);
}

if (isset($_POST['ClearLoginHistory'])) {
    if (!isset($_POST['csfr_token']) || !$currentUser->validateCSFRToken($_POST['csfr_token'])) {
        erLhcoreClassModule::redirect('system/recaptcha');
        exit;
    }

    erLhcoreClassPowCaptcha::clearLoginHistory();
    $tpl->set('loginhistory_cleared', true);
}

// v1.5.6: revoke individual trusted device
if (isset($_POST['RemoveTrustedDevice'])) {
    if (!isset($_POST['csfr_token']) || !$currentUser->validateCSFRToken($_POST['csfr_token'])) {
        erLhcoreClassModule::redirect('system/recaptcha');
        exit;
    }

    $selector = isset($_POST['selector']) ? trim((string)$_POST['selector']) : '';
    if ($selector !== '' && erLhcoreClassPowTwoFactor::revokeTrustedDevice($selector)) {
        $tpl->set('trusted_device_removed', true);
    }
}

// v1.5.6: revoke all trusted devices
if (isset($_POST['ResetTrustedDevices'])) {
    if (!isset($_POST['csfr_token']) || !$currentUser->validateCSFRToken($_POST['csfr_token'])) {
        erLhcoreClassModule::redirect('system/recaptcha');
        exit;
    }

    erLhcoreClassPowTwoFactor::clearTrustedDevices();
    $tpl->set('trusted_devices_cleared', true);
}

// v1.5.7: revoke individual persistent session
if (isset($_POST['RemovePersistentSession'])) {
    if (!isset($_POST['csfr_token']) || !$currentUser->validateCSFRToken($_POST['csfr_token'])) {
        erLhcoreClassModule::redirect('system/recaptcha');
        exit;
    }

    $selector = isset($_POST['selector']) ? trim((string)$_POST['selector']) : '';
    if ($selector !== '' && erLhcoreClassPowPersistentLogin::revokeSession($selector)) {
        $tpl->set('persistent_session_removed', true);
    }
}

// v1.5.7: revoke all persistent sessions
if (isset($_POST['ResetPersistentSessions'])) {
    if (!isset($_POST['csfr_token']) || !$currentUser->validateCSFRToken($_POST['csfr_token'])) {
        erLhcoreClassModule::redirect('system/recaptcha');
        exit;
    }

    erLhcoreClassPowPersistentLogin::clearAllSessions();
    $tpl->set('persistent_sessions_cleared', true);
}

$tpl->set('persistent_sessions_users', erLhcoreClassPowPersistentLogin::countUsers());
$tpl->set('persistent_sessions_count', erLhcoreClassPowPersistentLogin::countSessions());
$tpl->set('persistent_sessions_list', erLhcoreClassPowPersistentLogin::getSessionsList());
$tpl->set('trusted_devices_users', erLhcoreClassPowTwoFactor::countTrustedDeviceUsers());
$tpl->set('trusted_devices_count', erLhcoreClassPowTwoFactor::countTrustedDevices());
$tpl->set('trusted_devices_list', erLhcoreClassPowTwoFactor::getTrustedDevicesList());
$tpl->set('known_ips_users', erLhcoreClassPowCaptcha::countKnownIpUsers());
$tpl->set('known_ips_count', erLhcoreClassPowCaptcha::countKnownIps());
$tpl->set('known_ips_list', erLhcoreClassPowCaptcha::getKnownIpsList());
$tpl->set('rc_data', $data);
$tpl->set('pow_log', erLhcoreClassPowCaptcha::getAttemptLog());
$tpl->set('pow_failures_now', erLhcoreClassPowCaptcha::getRecentFailureCount());
$tpl->set('limited_ips', erLhcoreClassPowCaptcha::getLimitedIpsList());

$Result['content'] = $tpl->fetch();
$Result['path'] = array(
    array('url' => erLhcoreClassDesign::baseurl('system/configuration'), 'title' => erTranslationClassLhTranslation::getInstance()->getTranslation('system/htmlcode', 'System configuration')),
    array('title' => erTranslationClassLhTranslation::getInstance()->getTranslation('system/configuration', 'Captcha settings'))
);

?>
