<?php
declare(strict_types=1);
/** @var array $_ @var \OCP\IL10N $l */

\OCP\Util::addTranslations('vaultcheck');
foreach ([
	'common/tokens', 'common/shell-chrome', 'common/app-layout', 'common/navigation',
	'common/mobile-nav', 'common/form-controls', 'common/page-patterns',
	'common/notification-surfaces', 'common/dialogs', 'common/switch-field',
	'common/badges', 'common/surfaces', 'common/view-components', 'common/field-errors', 'vaultcheck-main',
] as $vcStyle) {
	\OCP\Util::addStyle('vaultcheck', $vcStyle);
}
foreach ([
	'common/toasts', 'common/field-errors', 'common/focus-preservation', 'common/mobile-nav', 'common/view-components', 'app',
	'vendor/libsodium-sumo', 'vendor/libsodium-wrappers', 'vendor/vaultcrypto',
	'vaultcheck-main',
] as $vcScript) {
	\OCP\Util::addScript('vaultcheck', $vcScript);
}

if (empty($_['navGroups'])) {
	$vcHomeUrl = '#';
	if (!empty($_['urlGenerator'])) {
		try {
			$vcHomeUrl = $_['urlGenerator']->linkToRoute('vaultcheck.page.index');
		} catch (\Throwable $e) {
			$vcHomeUrl = '#';
		}
	}
	$_['navGroups'] = [[
		'label' => $l->t('My Vault'),
		'items' => [[
			'id' => 'vault',
			'label' => $l->t('My Vault'),
			'href' => $vcHomeUrl,
			'icon' => 'shield',
			'active' => true,
		]],
	]];
}
if (empty($_['clientHints'])) {
	$vcLocaleString = 'en-US';
	try {
		$vcLocaleString = $l->getLocaleString() ?: 'en-US';
	} catch (\Throwable $e) {
		$vcLocaleString = 'en-US';
	}
	$_['clientHints'] = [
		'locale' => $vcLocaleString,
		'htmlLang' => $vcLocaleString,
		'timezone' => date_default_timezone_get(),
	];
}

require __DIR__ . '/common/page-start.php';

/*
 * VaultCheck workspace (VC-03 slice 1). Server-rendered shell only — all
 * item plaintext is decrypted client-side (zero-knowledge); this template
 * renders state scaffolding (loading / locked / init / vault) and the
 * window.vcStrings catalog island the client reads for every UI string.
 */
	$vcMsgids = [
		'Skip to main content', 'Skip to navigation', 'Breadcrumb', 'Active session context',
		'Role', 'Timezone', 'Member', 'Viewer',
		'Settings', 'VaultCheck', 'Close', 'Remove',
		'No matches', 'Search failed', 'Unexpected error', 'Something went wrong.',
		'Invalid value.', 'Remove filter', 'Active filters', 'Clear all',
		'Discard changes?', 'You have unsaved changes in this dialog.', 'Discard', 'Loading your vault…',
		'Unlock your vault', 'Enter your vault passphrase to unlock your items.', 'Vault passphrase', 'Unlock',
		'Use recovery key instead', 'Use passphrase instead', 'Recovery key', 'Enter the 32-character recovery key you saved when creating your vault.',
		'Unlock with recovery key', 'Wrong passphrase or corrupted vault. Please check your passphrase and try again.', 'Create your vault', 'Choose a strong passphrase. You cannot recover your vault without it or your recovery key.',
		'Passphrase', 'Repeat passphrase', 'Passphrases do not match.', 'Passphrase is too short. Use at least 12 characters.',
		'Weak', 'Fair', 'Strong', 'Strength: %s',
		'Create vault', 'Save your recovery key', 'Write down this recovery key and keep it somewhere safe. You will need it if you forget your passphrase. It is shown only once.', 'Copy recovery key',
		'Recovery key copied.', 'Confirm recovery key', 'Re-type one group to confirm you saved it.', 'Group %s',
		'That group does not match. Please check your saved recovery key.', 'I have saved my recovery key', 'Continue', 'Cancel',
		'Save', 'Saving…', 'Vault locked. Unlock to continue.', 'Your vault locked automatically due to inactivity.',
		'Lock vault', 'My Vault', 'Search items', 'Search by title, username, tag or folder',
		'Folder', 'All folders', 'No folder', 'Tag',
		'All tags', 'Type', 'All types', 'Favorites only',
		'Apply', 'Clear', 'No items found', 'No items match your filters. Clear the filters or add a new item.',
		'Your vault is empty.', 'Add your first item to get started.', 'New item', 'Add item',
		'Login', 'Secure note', 'Card', 'Identity',
		'SSH key', 'Environment variables', 'Favorite', 'Open item %s',
		'Item details', 'Back to list', 'Edit', 'Delete',
		'Delete this item?', 'This item will be permanently removed from your vault.', 'Delete item', 'Reveal',
		'Hide', 'Reveal %s', 'Hide %s', 'Copy %s',
		'Copy', 'Copied to clipboard. It will be cleared automatically.', 'Clipboard cleared.', 'Title',
		'Username', 'Password', 'Website', 'Notes',
		'Body', 'One-time code', 'Current one-time code: %s', 'Card holder',
		'Card number', 'Expiry (MM/YY)', 'Security code (CVV)', 'Full name',
		'Email', 'Phone', 'Date of birth', 'Address',
		'Public key', 'Copy public key', 'Fingerprint', 'Private key',
		'Reveal private key', 'Hide private key', 'Key', 'Value',
		'Created', 'Updated', 'Tags (comma separated)', 'Mark as favorite',
		'Edit item', 'Save item', 'Item title is required.', 'Generate password',
		'Generate PIN', 'Add variable', 'Remove variable', 'TOTP secret (Base32, optional)',
		'Change passphrase', 'Current passphrase', 'New passphrase', 'Repeat new passphrase',
		'Your items stay encrypted with the same vault key; only the passphrase changes.', 'Freeze vault', 'Freeze this vault?', 'Freezing blocks agent tokens, claim links and key handovers until you verify your key again. Item reads still work.',
		'Freeze', 'Item saved.', 'Item deleted.', 'Vault created.',
		'Vault unlocked.', 'Passphrase changed.', 'Vault frozen.', 'A vault already exists for your account.',
		'No vault found. Create your vault to get started.', 'This item was changed on the server while you were editing. Reload the list and try again.', 'The vault key-derivation settings are too weak and were refused for your protection.', 'The required public key was not found.',
		'You do not have permission to do that.', 'This item is too large to save.', 'Your vault item limit has been reached.', 'The request could not be processed. Please check your input.',
		'Your vault is frozen. Verify your key to unfreeze it.', 'Key verification failed. Please try again.', 'The requested item was not found.', 'Network error. Please check your connection and try again.',
		'Server error. Please try again later.', 'Something went wrong. Please try again.', 'That recovery key is not valid. Please check the characters and try again.', 'This one-time code setting is not supported.',
		'Copying is not available in this browser context.', 'This item could not be decrypted. It may be damaged.', 'Your session has expired. Please unlock your vault again.', 'JavaScript is required to unlock and use your vault.',
		'Select an item to view its details.',
		'Add member', 'Add people or groups', 'All items in this collection will be removed for everyone. This cannot be undone.', 'Collection', 'Collection created.', 'Collection deleted.', 'Collection key rotated.', 'Collection name', 'Collection renamed.', 'Copy item (keep my copy)', 'Create collection', 'Delete collection', 'Delete this collection?', 'Done', 'Editor', 'Group', 'Group linked.', 'Group unlinked.', 'History', 'Invitation pending', 'Item history', 'Item shared.', 'Key rotation needed', 'Link group', 'Manage collection', 'Manage members', 'Manager', 'Member added.', 'Member removed.', 'Members', 'Move item (remove from My Vault)', 'New collection', 'New collection name', 'No earlier versions.', 'Remove member?', 'Restore', 'Role updated.', 'Rotate collection key', 'Save name', 'Save to', 'Share', 'Share into', 'Share item', 'Shared collection', 'Shared collections', 'The current version will be replaced by this earlier version. The current version stays in the history.', 'Type at least 2 characters', 'Unlink group', 'Version restored.', 'Waiting for key handover', 'You do not belong to any shared collection yet.', 'Version %s', 'Restore version %s?', 'Remove %s from this collection?', '1 month', '2 weeks', 'Access expires', 'Activity', 'Add at least one person or group.', 'Collection activity', 'Collection created', 'Collection deleted', 'Collection key rotated', 'Collection renamed', 'Expires', 'Group linked', 'Group unlinked', 'Invitation accepted', 'Key access revoked', 'Key handover completed', 'Member added', 'Member removed', 'Moving removes your personal copy.', 'Never', 'No activity yet.', 'Role updated', 'They keep whatever they could already read. The collection key will be rotated so they cannot read new changes.', '%s will be able to read this item.',
	];
	$vcErrorSentences = [
		'vault_exists' => 'A vault already exists for your account.',
		'vault_not_found' => 'No vault found. Create your vault to get started.',
		'version_conflict' => 'This item was changed on the server while you were editing. Reload the list and try again.',
		'kdf_params_unsupported' => 'The vault key-derivation settings are too weak and were refused for your protection.',
		'pubkey_not_found' => 'The required public key was not found.',
		'insufficient_role' => 'You do not have permission to do that.',
		'item_too_large' => 'This item is too large to save.',
		'quota_exceeded' => 'Your vault item limit has been reached.',
		'invalid_payload' => 'The request could not be processed. Please check your input.',
		'lockdown_active' => 'Your vault is frozen. Verify your key to unfreeze it.',
		'unlock_challenge_failed' => 'Key verification failed. Please try again.',
		'not_found' => 'The requested item was not found.',
		'network_error' => 'Network error. Please check your connection and try again.',
		'server_error' => 'Server error. Please try again later.',
		'generic_fallback' => 'Something went wrong. Please try again.',
		'wrong_passphrase_or_corrupt' => 'Wrong passphrase or corrupted vault. Please check your passphrase and try again.',
		'invalid_recovery_key' => 'That recovery key is not valid. Please check the characters and try again.',
		'totp_params_unsupported' => 'This one-time code setting is not supported.',
		'clipboard_unavailable' => 'Copying is not available in this browser context.',
		'decrypt_failed' => 'This item could not be decrypted. It may be damaged.',
		'session_expired' => 'Your session has expired. Please unlock your vault again.',
		'forbidden' => 'You do not have permission to do that.',
		'pubkey_mutation_forbidden' => 'You do not have permission to do that.',
		'validation_failed' => 'The request could not be processed. Please check your input.',
		'not_locked_down' => 'Key verification failed. Please try again.',
		'unlock_challenge_invalid' => 'Key verification failed. Please try again.',
		'member_exists' => 'That user is already a member of this collection.',
		'last_manager' => 'Promote another manager before removing or demoting the last one.',
		'key_version_conflict' => 'The collection key has changed. Reload and try again.',
		'rotation_incomplete' => 'Key rotation is incomplete. Reload and try again.',
		'wrap_not_ready' => 'The key handover has not arrived yet. Try again later.',
		'wrap_not_pending' => 'That member already holds the collection key.',
	];
	$vcPlurals = [
		['%n item', '%n items'],
		['Your vault will lock in %n second.', 'Your vault will lock in %n seconds.'],
		['New code in %n second.', 'New code in %n seconds.'],
	];
$vcStrings = [];
// Placeholder msgids must be translated with '%s' args so the JS catalog
// keeps its substitution patterns (plain t() would vsprintf-fail/warn).
foreach ($vcMsgids as $vcMsgid) {
	$vcPlaceholders = substr_count($vcMsgid, '%s');
	$vcStrings[$vcMsgid] = $vcPlaceholders > 0
		? (string)$l->t($vcMsgid, array_fill(0, $vcPlaceholders, '%s'))
		: (string)$l->t($vcMsgid);
}
foreach ($vcErrorSentences as $vcCode => $vcSentence) {
	$vcStrings['errors.' . $vcCode] = (string)$l->t($vcSentence);
}
foreach ($vcPlurals as $vcPluralPair) {
	// n() bakes the count in; swap the sentinel count back to '%n' so the
	// JS plural helper can substitute the real value (frozen 3 strings —
	// the count digit occurs nowhere else in them).
	$vcStrings['plural:' . $vcPluralPair[0]] = [
		str_replace('1', '%n', (string)$l->n($vcPluralPair[0], $vcPluralPair[1], 1)),
		str_replace('2', '%n', (string)$l->n($vcPluralPair[0], $vcPluralPair[1], 2)),
	];
}
$vcStringsJson = json_encode(
	$vcStrings,
	JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP
);
?>
<section class="vc-workspace-root" data-vc-root>
	<noscript>
		<p class="vc-callout vc-callout--warning" role="alert">
			<?php p($l->t('JavaScript is required to unlock and use your vault.')); ?>
		</p>
	</noscript>

	<div class="vc-loading vc-workspace__loading" id="vc-loading" role="status" aria-busy="true">
		<span><?php p($l->t('Loading your vault…')); ?></span>
	</div>

	<!-- Locked state: passphrase unlock + recovery-key alternative -->
	<section id="vc-locked" class="vc-auth" hidden aria-labelledby="vc-locked-title">
		<div class="vc-auth__card">
			<h2 id="vc-locked-title"><?php p($l->t('Unlock your vault')); ?></h2>

			<form id="vc-unlock-form" novalidate>
				<p class="vc-auth__hint"><?php p($l->t('Enter your vault passphrase to unlock your items.')); ?></p>
				<p class="vc-auth__error" id="vc-unlock-error" role="alert" hidden></p>
				<div class="vc-field">
					<label class="vc-label" for="vc-unlock-passphrase"><?php p($l->t('Vault passphrase')); ?></label>
					<input class="vc-input" id="vc-unlock-passphrase" name="passphrase" type="password"
						autocomplete="current-password" required />
				</div>
				<div class="vc-auth__actions">
					<button type="submit" class="vc-btn vc-btn--primary vc-btn--large" id="vc-unlock-submit">
						<?php p($l->t('Unlock')); ?>
					</button>
				</div>
				<p class="vc-auth__switch">
					<button type="button" class="vc-btn vc-btn--ghost" id="vc-switch-to-recovery">
						<?php p($l->t('Use recovery key instead')); ?>
					</button>
				</p>
			</form>

			<form id="vc-unlock-recovery-form" novalidate hidden>
				<p class="vc-auth__hint"><?php p($l->t('Enter the 32-character recovery key you saved when creating your vault.')); ?></p>
				<p class="vc-auth__error" id="vc-unlock-recovery-error" role="alert" hidden></p>
				<div class="vc-field">
					<label class="vc-label" for="vc-unlock-recovery-key"><?php p($l->t('Recovery key')); ?></label>
					<input class="vc-input" id="vc-unlock-recovery-key" name="recovery_key" type="text"
						autocomplete="off" autocapitalize="characters" spellcheck="false" required />
				</div>
				<div class="vc-auth__actions">
					<button type="submit" class="vc-btn vc-btn--primary vc-btn--large" id="vc-unlock-recovery-submit">
						<?php p($l->t('Unlock with recovery key')); ?>
					</button>
				</div>
				<p class="vc-auth__switch">
					<button type="button" class="vc-btn vc-btn--ghost" id="vc-switch-to-passphrase">
						<?php p($l->t('Use passphrase instead')); ?>
					</button>
				</p>
			</form>
		</div>
	</section>

	<!-- Init state: passphrase + strength meter, then recovery-key ceremony (OC-1) -->
	<section id="vc-init" class="vc-auth" hidden aria-labelledby="vc-init-title">
		<div class="vc-auth__card">
			<form id="vc-init-form" novalidate>
				<h2 id="vc-init-title"><?php p($l->t('Create your vault')); ?></h2>
				<p class="vc-auth__hint"><?php p($l->t('Choose a strong passphrase. You cannot recover your vault without it or your recovery key.')); ?></p>
				<p class="vc-auth__error" id="vc-init-error" role="alert" hidden></p>
				<div class="vc-field">
					<label class="vc-label" for="vc-init-passphrase"><?php p($l->t('Passphrase')); ?></label>
					<input class="vc-input" id="vc-init-passphrase" name="passphrase" type="password"
						autocomplete="new-password" required aria-describedby="vc-meter-label" />
					<div class="vc-meter">
						<span class="vc-meter__label" id="vc-meter-label"><?php p($l->t('Strength: %s', [''])); ?></span>
						<div class="vc-meter__track" id="vc-meter" role="meter"
							aria-labelledby="vc-meter-label" aria-valuemin="0" aria-valuemax="3"
							aria-valuenow="0" aria-valuetext="<?php p($l->t('Weak')); ?>">
							<span class="vc-meter__seg" data-vc-seg="1" aria-hidden="true"></span>
							<span class="vc-meter__seg" data-vc-seg="2" aria-hidden="true"></span>
							<span class="vc-meter__seg" data-vc-seg="3" aria-hidden="true"></span>
						</div>
					</div>
				</div>
				<div class="vc-field">
					<label class="vc-label" for="vc-init-passphrase-confirm"><?php p($l->t('Repeat passphrase')); ?></label>
					<input class="vc-input" id="vc-init-passphrase-confirm" name="passphrase_confirm" type="password"
						autocomplete="new-password" required />
				</div>
				<div class="vc-auth__actions">
					<button type="submit" class="vc-btn vc-btn--primary vc-btn--large" id="vc-init-submit">
						<?php p($l->t('Create vault')); ?>
					</button>
				</div>
			</form>

			<div id="vc-init-recovery" hidden>
				<h2 id="vc-init-recovery-title"><?php p($l->t('Save your recovery key')); ?></h2>
				<div class="vc-recovery">
					<div class="vc-recovery__groups" id="vc-recovery-groups" role="group"
						aria-label="<?php p($l->t('Recovery key')); ?>"></div>
					<button type="button" class="vc-btn vc-btn--secondary" id="vc-recovery-copy">
						<?php p($l->t('Copy recovery key')); ?>
					</button>
				</div>
				<p class="vc-auth__hint"><?php p($l->t('Write down this recovery key and keep it somewhere safe. You will need it if you forget your passphrase. It is shown only once.')); ?></p>
				<form id="vc-init-recovery-form" novalidate>
					<p class="vc-auth__error" id="vc-init-recovery-error" role="alert" hidden></p>
					<p class="vc-auth__hint">
						<span id="vc-recovery-confirm-hint"><?php p($l->t('Re-type one group to confirm you saved it.')); ?></span>
					</p>
					<div class="vc-field">
						<label class="vc-label" id="vc-recovery-confirm-label" for="vc-recovery-confirm-input"></label>
						<input class="vc-input" id="vc-recovery-confirm-input" name="recovery_group" type="text"
							autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="8" required />
					</div>
					<div class="vc-auth__actions">
						<button type="submit" class="vc-btn vc-btn--primary vc-btn--large" id="vc-recovery-confirm-submit">
							<?php p($l->t('I have saved my recovery key')); ?>
						</button>
					</div>
				</form>
			</div>
		</div>
	</section>

	<!-- Unlocked state: two-pane workspace (VIS-03) -->
	<section id="vc-vault" hidden aria-label="<?php p($l->t('My Vault')); ?>">
		<div class="vc-workspace">
			<div class="vc-list-pane">
				<div class="vc-list-head">
					<h2 class="vc-list-head__title" id="vc-list-title"><?php p($l->t('My Vault')); ?></h2>
					<span class="vc-list-head__count" id="vc-list-count"></span>
					<span class="vc-badge vc-badge--neutral" id="vc-lock-badge" hidden>
						<span class="vc-badge__label"><?php p($l->t('Vault locked. Unlock to continue.')); ?></span>
					</span>
				</div>

				<div class="vc-filter-panel" id="vc-filter-panel">
					<div class="vc-filter-panel__head">
						<h3 class="vc-sr-only"><?php p($l->t('Search items')); ?></h3>
					</div>
					<div class="vc-filter-panel__body">
						<form class="vc-filter-panel__form" id="vc-filter-form" novalidate>
							<div class="vc-filter-grid vc-filter-grid--search">
								<div class="vc-filter-field">
									<label class="vc-filter-field__label" for="vc-filter-q"><?php p($l->t('Search items')); ?></label>
									<div class="vc-filter-field__control">
										<input class="vc-input" id="vc-filter-q" name="q" type="search"
											placeholder="<?php p($l->t('Search by title, username, tag or folder')); ?>"
											autocomplete="off" />
									</div>
								</div>
								<div class="vc-filter-field">
									<label class="vc-filter-field__label" for="vc-filter-type"><?php p($l->t('Type')); ?></label>
									<div class="vc-filter-field__control">
										<select class="vc-select" id="vc-filter-type" name="type">
											<option value=""><?php p($l->t('All types')); ?></option>
											<option value="login"><?php p($l->t('Login')); ?></option>
											<option value="note"><?php p($l->t('Secure note')); ?></option>
											<option value="card"><?php p($l->t('Card')); ?></option>
											<option value="identity"><?php p($l->t('Identity')); ?></option>
											<option value="sshkey"><?php p($l->t('SSH key')); ?></option>
											<option value="env"><?php p($l->t('Environment variables')); ?></option>
										</select>
									</div>
								</div>
								<div class="vc-filter-field">
									<label class="vc-filter-field__label" for="vc-filter-folder"><?php p($l->t('Folder')); ?></label>
									<div class="vc-filter-field__control">
										<select class="vc-select" id="vc-filter-folder" name="folder">
											<option value=""><?php p($l->t('All folders')); ?></option>
										</select>
									</div>
								</div>
								<div class="vc-filter-field">
									<label class="vc-filter-field__label" for="vc-filter-tag"><?php p($l->t('Tag')); ?></label>
									<div class="vc-filter-field__control">
										<select class="vc-select" id="vc-filter-tag" name="tag">
											<option value=""><?php p($l->t('All tags')); ?></option>
										</select>
									</div>
								</div>
								<div class="vc-filter-field vc-filter-field--actions">
									<span class="vc-filter-field__label" aria-hidden="true"></span>
									<div class="vc-filter-field__control vc-switch-field">
										<label for="vc-filter-favorite">
											<input type="checkbox" id="vc-filter-favorite" name="favorite" value="1" />
											<?php p($l->t('Favorites only')); ?>
										</label>
									</div>
								</div>
							</div>
							<div class="vc-filter-panel__actions">
								<button type="submit" class="vc-btn vc-btn--primary" id="vc-filter-apply">
									<?php p($l->t('Apply')); ?>
								</button>
								<button type="reset" class="vc-btn vc-btn--secondary" data-filter-clear id="vc-filter-clear">
									<?php p($l->t('Clear')); ?>
								</button>
							</div>
							<div data-filter-summary id="vc-filter-summary" hidden></div>
						</form>
					</div>
				</div>

				<ul class="vc-item-list" id="vc-item-list"></ul>

				<div class="vc-empty-state" id="vc-empty" hidden>
					<h3 class="vc-empty-state__title" id="vc-empty-title"></h3>
					<p class="vc-empty-state__text" id="vc-empty-text"></p>
					<button type="button" class="vc-btn vc-btn--primary" id="vc-empty-add">
						<?php p($l->t('Add item')); ?>
					</button>
				</div>

				<div class="vc-security-row">
					<button type="button" class="vc-btn vc-btn--secondary" id="vc-collections-btn">
						<?php p($l->t('Shared collections')); ?>
					</button>
					<button type="button" class="vc-btn vc-btn--secondary" id="vc-change-passphrase-btn">
						<?php p($l->t('Change passphrase')); ?>
					</button>
					<button type="button" class="vc-btn vc-btn--danger" id="vc-freeze-btn">
						<?php p($l->t('Freeze vault')); ?>
					</button>
				</div>
			</div>

			<section class="vc-detail-pane" id="vc-detail" aria-labelledby="vc-detail-title">
				<div id="vc-detail-body">
					<p class="vc-detail__placeholder"><?php p($l->t('Select an item to view its details.')); ?></p>
				</div>
			</section>
		</div>
	</section>

	<div id="vc-status-live" class="vc-sr-only" role="status" aria-live="polite" aria-atomic="true"></div>
</section>

<script type="application/json" id="vc-strings-json"><?php print_unescaped($vcStringsJson); ?></script>

<?php require __DIR__ . '/common/page-end.php'; ?>
