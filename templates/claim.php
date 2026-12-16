<?php
declare(strict_types=1);
/** @var array $_ @var \OCP\IL10N $l */

/*
 * VC-12 guest claim page (VIS-01). Guest canvas — no check-shell sidebar,
 * vc tokens only. Every user-facing string resolves through the locale
 * chain ?lang= → Accept-Language → instance default → en (L5-05): the
 * controller may inject an explicit l10nOverride for ?lang=.
 */
$vcL = $_['l10nOverride'] ?? $l;

\OCP\Util::addScript('vaultcheck', 'common/l10n-boot');
\OCP\Util::addTranslations('vaultcheck');
foreach (['common/tokens', 'common/form-controls', 'common/notification-surfaces', 'common/badges', 'common/surfaces', 'vaultcheck-claim', 'app'] as $vcStyle) {
	\OCP\Util::addStyle('vaultcheck', $vcStyle);
}
\OCP\Util::addScript('vaultcheck', 'vendor/libsodium-sumo');
\OCP\Util::addScript('vaultcheck', 'vendor/libsodium-wrappers');
\OCP\Util::addScript('vaultcheck', 'vendor/vaultcrypto');
\OCP\Util::addScript('vaultcheck', 'vaultcheck-claim-page');

$vcClaimMsgids = [
	'Someone shared a secret with you',
	'This link works once. Copy anything you need before closing.',
	'This link was already used. Ask the sender to issue a new one.',
	'This link has expired. Ask the sender to issue a new one.',
	'This link does not exist. Check that you copied the whole address.',
	'This link is protected by a passphrase. Enter it to reveal the secret.',
	'Wrong passphrase. Check it with the sender and try again.',
	'Passphrase',
	'Reveal the secret',
	'Revealing…',
	'Secret',
	'Copy',
	'Copied to clipboard. It will be cleared automatically.',
	'Send the whole link when you share it — including the part after #. Without it, the secret cannot be opened.',
	'Ask the sender to issue a new link if you need the secret again.',
	'Someone is asking you for a secret',
	'Enter the secret below. It is encrypted on this device before it is sent — the server never sees it.',
	'Title',
	'Username',
	'Password',
	'Website',
	'Notes',
	'Send secret',
	'Sending…',
	'Checking the request…',
	'The request does not match this link. Do not send anything — the request may have been tampered with.',
	'Secret sent. The requester will find it in their vault.',
	'File',
	'Download file',
	'Your file is ready',
	'Preparing…',
	'Verifying…',
	'Too many attempts. Please wait and try again.',
	'Something went wrong. Please try again.',
	'A title is required.',
	'Please enter the secret to send.',
	'This secret will be delivered once, to the person who asked for it.',
	'Loading…',
];
$vcStrings = [];
foreach ($vcClaimMsgids as $vcMsgid) {
	$vcPlaceholders = substr_count($vcMsgid, '%s');
	$vcStrings[$vcMsgid] = $vcPlaceholders > 0
		? (string)$vcL->t($vcMsgid, array_fill(0, $vcPlaceholders, '%s'))
		: (string)$vcL->t($vcMsgid);
}
$vcStringsJson = json_encode(
	$vcStrings,
	JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP
);
?>
<div class="vc-claim-root" data-vc-claim-root
	data-claim-id="<?php p($_['claimId'] ?? ''); ?>">
	<noscript>
		<p class="vc-callout vc-callout--warning" role="alert">
			<?php p($vcL->t('JavaScript is required to open this link.')); ?>
		</p>
	</noscript>
	<script type="application/json" id="vc-claim-strings"><?php print_unescaped($vcStringsJson); ?></script>

	<div class="vc-claim-card">
		<div class="vc-claim-card__body">
			<p class="vc-claim__brand"><?php p($vcL->t('VaultCheck')); ?></p>

			<!-- Loading -->
			<div id="vcc-loading" role="status" aria-busy="true">
				<h1 class="vc-claim__title" tabindex="-1"><?php p($vcL->t('Loading…')); ?></h1>
			</div>

			<!-- Fetch mode: passphrase gate (shown only when required) -->
			<section id="vcc-passgate" class="vc-form" hidden role="region" aria-labelledby="vcc-passgate-title">
				<h1 class="vc-claim__title" id="vcc-passgate-title" tabindex="-1"><?php p($vcL->t('Someone shared a secret with you')); ?></h1>
				<p class="vc-claim__lead"><?php p($vcL->t('This link is protected by a passphrase. Enter it to reveal the secret.')); ?></p>
				<p class="vc-field-error" id="vcc-passgate-error" role="alert" hidden></p>
				<form id="vcc-passgate-form" class="vc-form" novalidate>
					<div class="vc-field">
						<label class="vc-label" for="vcc-passphrase"><?php p($vcL->t('Passphrase')); ?></label>
						<input class="vc-input" id="vcc-passphrase" name="passphrase" type="password" required />
					</div>
					<div class="vc-claim__actions">
						<button type="submit" class="vc-btn vc-btn--primary vc-btn--large" id="vcc-passgate-submit">
							<?php p($vcL->t('Reveal the secret')); ?>
						</button>
					</div>
				</form>
			</section>

			<!-- Fetch mode: reveal prompt -->
			<section id="vcc-reveal" class="vc-form" hidden role="region" aria-labelledby="vcc-reveal-title">
				<h1 class="vc-claim__title" id="vcc-reveal-title" tabindex="-1"><?php p($vcL->t('Someone shared a secret with you')); ?></h1>
				<p class="vc-claim__lead"><?php p($vcL->t('This link works once. Copy anything you need before closing.')); ?></p>
				<p class="vc-field-error" id="vcc-reveal-error" role="alert" hidden></p>
				<div class="vc-claim__actions">
					<button type="button" class="vc-btn vc-btn--primary vc-btn--large" id="vcc-reveal-btn">
						<?php p($vcL->t('Reveal the secret')); ?>
					</button>
				</div>
			</section>

			<!-- Fetch mode: revealed payload -->
			<section id="vcc-secret" hidden role="region" aria-labelledby="vcc-secret-title">
				<h1 class="vc-claim__title" id="vcc-secret-title" tabindex="-1"><?php p($vcL->t('Secret')); ?></h1>
				<div id="vcc-secret-fields" class="vc-claim__fields"></div>
				<p class="vc-claim__hint"><?php p($vcL->t('Ask the sender to issue a new link if you need the secret again.')); ?></p>
			</section>

			<!-- Request mode: submit form -->
			<section id="vcc-submit" class="vc-form" hidden role="region" aria-labelledby="vcc-submit-title">
				<h1 class="vc-claim__title" id="vcc-submit-title" tabindex="-1"><?php p($vcL->t('Someone is asking you for a secret')); ?></h1>
				<p class="vc-claim__lead"><?php p($vcL->t('Enter the secret below. It is encrypted on this device before it is sent — the server never sees it.')); ?></p>
				<p class="vc-field-error" id="vcc-submit-error" role="alert" hidden></p>
				<p class="vc-field-error" id="vcc-fingerprint-error" role="alert" hidden></p>
				<form id="vcc-submit-form" class="vc-form" novalidate>
					<div class="vc-field">
						<label class="vc-label" for="vcc-f-title"><?php p($vcL->t('Title')); ?></label>
						<input class="vc-input" id="vcc-f-title" name="title" type="text" maxlength="120" required />
					</div>
					<div class="vc-field">
						<label class="vc-label" for="vcc-f-username"><?php p($vcL->t('Username')); ?></label>
						<input class="vc-input" id="vcc-f-username" name="username" type="text" autocomplete="off" />
					</div>
					<div class="vc-field">
						<label class="vc-label" for="vcc-f-password"><?php p($vcL->t('Password')); ?></label>
						<input class="vc-input" id="vcc-f-password" name="password" type="text" autocomplete="off" />
					</div>
					<div class="vc-field">
						<label class="vc-label" for="vcc-f-url"><?php p($vcL->t('Website')); ?></label>
						<input class="vc-input" id="vcc-f-url" name="url" type="url" autocomplete="off" />
					</div>
					<div class="vc-field">
						<label class="vc-label" for="vcc-f-notes"><?php p($vcL->t('Notes')); ?></label>
						<textarea class="vc-input" id="vcc-f-notes" name="notes" rows="3"></textarea>
					</div>
					<p class="vc-claim__hint"><?php p($vcL->t('This secret will be delivered once, to the person who asked for it.')); ?></p>
					<div class="vc-claim__actions">
						<button type="submit" class="vc-btn vc-btn--primary vc-btn--large" id="vcc-submit-btn">
							<?php p($vcL->t('Send secret')); ?>
						</button>
					</div>
				</form>
			</section>

			<!-- Request mode: done -->
			<section id="vcc-sent" hidden role="region" aria-labelledby="vcc-sent-title">
				<h1 class="vc-claim__title" id="vcc-sent-title" tabindex="-1"><?php p($vcL->t('Secret sent. The requester will find it in their vault.')); ?></h1>
			</section>

			<!-- Terminal error states (410 consumed/expired, 404, throttle) -->
			<section id="vcc-dead" hidden role="region" aria-labelledby="vcc-dead-title">
				<h1 class="vc-claim__title" id="vcc-dead-title" tabindex="-1"></h1>
				<p class="vc-claim__lead" id="vcc-dead-lead"></p>
			</section>
		</div>
		<p class="vc-claim__foot"><?php p($vcL->t('Send the whole link when you share it — including the part after #. Without it, the secret cannot be opened.')); ?></p>
	</div>
</div>
