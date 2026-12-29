<?php
#[\AllowDynamicProperties]
class erLhcoreClassExtensionLhcpowcaptcha
{
    public function __construct()
    {
    }

    public function run()
    {
        $this->registerAutoload();
        $this->registerEvents();
        $this->handleActions();
    }

    public function handleActions()
    {
        // Restore expired operator session from IP-independent persistent cookie when enabled
        if (class_exists('erLhcoreClassPowPersistentLogin')) {
            erLhcoreClassPowPersistentLogin::tryAutoLogin();
        }

        $isClear = isset($_POST['ClearLoginHistory']);
        if ($isClear) {
            if (class_exists('erLhcoreClassUser')) {
                $currentUser = \erLhcoreClassUser::instance();
                if ($currentUser->isLogged()) {
                    $token = isset($_POST['csfr_token']) ? (string)$_POST['csfr_token'] : '';
                    $csrfOk = ($token !== '' && method_exists($currentUser, 'validateCSFRToken') && $currentUser->validateCSFRToken($token));
                    if ($csrfOk) {
                        erLhcoreClassPowCaptcha::clearLoginHistory();
                        if (session_status() === PHP_SESSION_ACTIVE) {
                            $_SESSION['pow_loginhistory_cleared'] = true;
                        }
                        if (class_exists('erLhcoreClassModule')) {
                            \erLhcoreClassModule::redirect('audit/loginhistory');
                            exit;
                        }
                    } else {
                        error_log('lhc_powcaptcha ClearLoginHistory (bootstrap): CSRF validation failed');
                    }
                }
            }
        }
    }

    public function registerAutoload()
    {
        spl_autoload_register(array($this, 'autoloadExt'), true, true);
        spl_autoload_register(array($this, 'autoload'), true, false);
    }

    public function autoloadExt($className)
    {
        if ($className === 'LiveHelperChat\\Validators\\CaptchaValidator') {
            include_once 'extension/lhcpowcaptcha/classes/CaptchaValidator.php';
        }
    }

    public function autoload($className)
    {
        $classesArray = array(
            'erLhcoreClassPowCaptcha' => 'extension/lhcpowcaptcha/classes/erlhcoreclasspowcaptcha.php',
            'erLhcoreClassPowMail' => 'extension/lhcpowcaptcha/classes/erlhcoreclasspowmail.php',
            'erLhcoreClassPowTwoFactor' => 'extension/lhcpowcaptcha/classes/erlhcoreclasspowtwofactor.php',
            'erLhcoreClassPowPersistentLogin' => 'extension/lhcpowcaptcha/classes/erlhcoreclasspowpersistentlogin.php',
        );

        if (isset($classesArray[$className])) {
            include_once $classesArray[$className];
        }
    }

    public function registerEvents()
    {
        if (class_exists('erLhcoreClassChatEventDispatcher')) {
            $dispatcher = \erLhcoreClassChatEventDispatcher::getInstance();

            // Hook before authentication to detect when a login attempt starts
            $dispatcher->listen('user.login_before_authenticate', array('erLhcoreClassPowCaptcha', 'onLoginBeforeAuthenticate'));

            // Hook after successful authentication to record success & alert on new IP
            $dispatcher->listen('user.login_after_success_authenticate', array('erLhcoreClassPowCaptcha', 'onLoginAfterSuccessAuthenticate'));

            // Wrap every outgoing LHC mail (password reminder, transcript, ...) in an HTML layout
            $dispatcher->listen('chatmail.setup_smtp', array('erLhcoreClassPowMail', 'onSetupSmtp'));

            // Hook login history audit view to inject clear button when enabled
            $dispatcher->listen('audit.login_history', array('erLhcoreClassPowCaptcha', 'onAuditLoginHistory'));

            // Revoke persistent login cookie when operator explicitly logs out
            $dispatcher->listen('user.after_logout', array('erLhcoreClassPowPersistentLogin', 'onAfterLogout'));
        }
    }
}
