<?php
$t = erTranslationClassLhTranslation::getInstance();
$pow2faSettings = erLhcoreClassPowCaptcha::getRecaptchaSettings();
$pow2faMode = isset($pow_2fa_mode) ? (string)$pow_2fa_mode : erLhcoreClassPowTwoFactor::getMode($pow2faSettings);
$pow2faDeviceTtl = isset($pow_2fa_device_ttl) ? (int)$pow_2fa_device_ttl : (int)$pow2faSettings['pow_2fa_device_ttl'];
$powCanTrust = ($pow2faMode !== 'ip');
$powJson = JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT;
?>
<h1><?php echo $t->getTranslation('pow/twofactor', 'Two-factor authentication'); ?></h1>

<?php if (isset($expired)) : ?>

    <div class="alert alert-warning">
        <?php echo $t->getTranslation('pow/twofactor', 'This verification has expired or is no longer valid. Please login again.'); ?>
    </div>
    <a class="btn btn-primary btn-sm" href="<?php echo erLhcoreClassDesign::baseurl('user/login') ?>"><?php echo $t->getTranslation('pow/twofactor', 'Back to login'); ?></a>

<?php else : ?>

    <?php if (isset($errors)) : ?>
        <?php include(erLhcoreClassDesign::designtpl('lhkernel/validation_error.tpl.php')); ?>
    <?php endif; ?>

    <?php if (!empty($info)) : ?>
        <div class="alert alert-success"><?php echo htmlspecialchars($info) ?></div>
    <?php endif; ?>

    <div id="pow-2fa-js-msg" class="alert" style="display:none;"></div>

    <p>
        <?php echo htmlspecialchars(erLhcoreClassPowTwoFactor::getPromptIntro($pow2faSettings)); ?>
        <b><?php echo htmlspecialchars($masked_email) ?></b>.
    </p>

    <form id="pow-2fa-form" method="post" action="<?php echo erLhcoreClassDesign::baseurl('powcaptcha/twofactor') ?>/<?php echo htmlspecialchars($token) ?>" autocomplete="off">
        <div class="form-group mb-3">
            <label><?php echo $t->getTranslation('pow/twofactor', 'Verification code'); ?></label>
            <input class="form-control form-control-lg text-center" type="text" name="code" inputmode="numeric" pattern="[0-9]*" maxlength="6" autocomplete="one-time-code" autofocus style="letter-spacing:8px;" />
        </div>

        <?php if ($powCanTrust) : ?>
        <div class="form-group mb-3">
            <label style="display:flex;align-items:flex-start;gap:8px;cursor:pointer;">
                <input type="checkbox" name="td_trust" id="pow-2fa-trust" value="1" checked="checked" style="margin-top:4px;" />
                <span><?php echo htmlspecialchars(sprintf($t->getTranslation('pow/twofactor', 'Trust this device for %d days (skip code on this browser even if IP changes)'), $pow2faDeviceTtl)); ?></span>
            </label>
        </div>
        <?php endif; ?>

        <?php include(erLhcoreClassDesign::designtpl('lhkernel/csfr_token.tpl.php')); ?>

        <div class="d-flex justify-content-between align-items-center">
            <div class="btn-group btn-group-sm" role="group">
                <input type="submit" class="btn btn-primary" name="VerifyCode" value="<?php echo htmlspecialchars($t->getTranslation('pow/twofactor', 'Verify')); ?>" />
                <input type="submit" class="btn btn-outline-secondary" name="ResendCode" value="<?php echo htmlspecialchars($t->getTranslation('pow/twofactor', 'Resend code')); ?>" />
            </div>
            <a class="small" href="<?php echo erLhcoreClassDesign::baseurl('user/login') ?>"><?php echo $t->getTranslation('pow/twofactor', 'Cancel'); ?></a>
        </div>
    </form>

    <?php if ($powCanTrust) : ?>
    <script>
    (function () {
        var form = document.getElementById('pow-2fa-form');
        var trustBox = document.getElementById('pow-2fa-trust');
        var msgBox = document.getElementById('pow-2fa-js-msg');
        if (!form || !trustBox || !window.crypto || !window.crypto.subtle || !window.indexedDB || !window.fetch) {
            return;
        }
        var URL_AJAX = <?php echo json_encode(erLhcoreClassDesign::baseurl('powcaptcha/challenge/twofactor'), $powJson) ?>;
        var TOKEN = <?php echo json_encode((string)$token, $powJson) ?>;
        var LOGIN_URL = <?php echo json_encode(erLhcoreClassDesign::baseurl('user/login'), $powJson) ?>;
        var keyPair = null;
        var pubB64 = '';
        var busy = false;

        function bytesToB64(buf) {
            var bytes = new Uint8Array(buf);
            var bin = '';
            for (var i = 0; i < bytes.length; i++) { bin += String.fromCharCode(bytes[i]); }
            return btoa(bin);
        }

        function saveKey(privKey) {
            return new Promise(function (resolve) {
                try {
                    var req = indexedDB.open('lhc_pow_2fa', 1);
                    req.onupgradeneeded = function () {
                        if (!req.result.objectStoreNames.contains('keys')) {
                            req.result.createObjectStore('keys');
                        }
                    };
                    req.onsuccess = function () {
                        try {
                            var db = req.result;
                            var tx = db.transaction('keys', 'readwrite');
                            tx.objectStore('keys').put(privKey, 'active');
                            tx.oncomplete = function () { db.close(); resolve(true); };
                            tx.onerror = function () { db.close(); resolve(false); };
                        } catch (e) { resolve(false); }
                    };
                    req.onerror = function () { resolve(false); };
                } catch (e) { resolve(false); }
            });
        }

        function showMsg(text, ok) {
            if (!msgBox) { return; }
            msgBox.style.display = 'block';
            msgBox.className = 'alert ' + (ok ? 'alert-success' : 'alert-danger');
            msgBox.textContent = text;
        }

        form.addEventListener('submit', async function (e) {
            var active = document.activeElement;
            if (active && active.name === 'ResendCode') {
                return;
            }
            if (!trustBox.checked || busy) {
                return;
            }
            e.preventDefault();
            busy = true;
            try {
                if (!keyPair) {
                    keyPair = await crypto.subtle.generateKey(
                        {name: 'ECDSA', namedCurve: 'P-256'},
                        false,
                        ['sign', 'verify']
                    );
                    var spki = await crypto.subtle.exportKey('spki', keyPair.publicKey);
                    pubB64 = bytesToB64(spki);
                }
                var fd = new FormData();
                fd.append('pow_2fa_ajax', '1');
                fd.append('token', TOKEN);
                fd.append('do', 'verify');
                fd.append('code', form.querySelector('input[name="code"]').value);
                fd.append('td_trust', '1');
                fd.append('td_pubkey', pubB64);

                var resp = await fetch(URL_AJAX, {method: 'POST', body: fd, credentials: 'same-origin'});
                var d = await resp.json();
                if (d && d.success) {
                    if (d.td_enrolled) {
                        await saveKey(keyPair.privateKey);
                    }
                    window.location.href = d.redirect;
                    return;
                }
                busy = false;
                if (d && d.fatal) {
                    showMsg(d.error || 'Expired', false);
                    setTimeout(function () { window.location.href = LOGIN_URL; }, 1500);
                    return;
                }
                showMsg((d && (d.error || d.info)) || 'Error', false);
            } catch (err) {
                busy = false;
                form.submit();
            }
        });
    })();
    </script>
    <?php endif; ?>

<?php endif; ?>
