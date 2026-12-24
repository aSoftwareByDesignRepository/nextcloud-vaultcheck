<?php
declare(strict_types=1);

use OCA\VaultCheck\Service\IconCatalog;

/** @var array $_ @var \OCP\IL10N $l */

\OCP\Util::addScript('vaultcheck', 'common/l10n-boot');
\OCP\Util::addTranslations('vaultcheck');
foreach ([
	'common/tokens', 'common/shell-chrome', 'common/app-layout', 'common/navigation',
	'common/mobile-nav', 'common/form-controls', 'common/page-patterns',
	'common/notification-surfaces', 'common/dialogs', 'common/switch-field',
	'common/badges', 'common/surfaces', 'common/view-components', 'common/field-errors', 'vaultcheck-main', 'vaultcheck-claim', 'app',
] as $vcStyle) {
	\OCP\Util::addStyle('vaultcheck', $vcStyle);
}
foreach ([
	'common/toasts', 'common/field-errors', 'common/app-feedback', 'common/focus-preservation', 'common/mobile-nav', 'common/view-components', 'app',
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
		'Vaults', 'All items', 'Only your private items', 'Private + shared', 'Shared vault', 'Shared vaults', 'New shared vault',
		'Send & back up', 'Share a secret once', 'One-time link, burns after reading', 'Back up vault', 'Signed .vcx backup',
		'No items in this vault yet.', 'Add the first item to this vault.', 'You do not belong to any shared vault yet.',
		'New vault name', 'Shared vault created.',
		'Invalid value.', 'Remove filter', 'Active filters', 'Clear all',
		'Discard changes?', 'You have unsaved changes in this dialog.', 'Discard', 'Loading your vault…',
		'Unlock your vault', 'Enter your vault passphrase to unlock your items.', 'Vault passphrase', 'Unlock',
		'Use recovery key instead', 'Use passphrase instead', 'Recovery key', 'Enter the 32-character recovery key you saved when creating your vault.',
		'Unlock with recovery key', 'Wrong passphrase or corrupted vault. Please check your passphrase and try again.', 'Create your vault', 'Choose a strong passphrase. You cannot recover your vault without it or your recovery key.',
		'Passphrase', 'Repeat passphrase', 'Passphrases do not match.', 'Passphrase is too short. Use at least 12 characters.',
		'Weak', 'Fair', 'Strong', 'Strength: %s',
		'Create vault', 'Save your recovery key', 'Write down this recovery key and keep it somewhere safe. You will need it if you forget your passphrase. It is shown only once.', 'Copy recovery key',
		'Recovery key copied.', 'Confirm recovery key', 'Re-type one group to confirm you saved it.', 'Group %s',
		'Re-type group %s to confirm you saved it. It is the highlighted box above.',
		'That does not match group %s. Check the highlighted box above and try again.', '(re-type this group)',
		'That group does not match. Please check your saved recovery key.', 'I have saved my recovery key', 'Continue', 'Cancel',
		'Save', 'Saving…', 'Vault locked. Unlock to continue.', 'Your vault locked automatically due to inactivity.',
		'Lock vault', 'My Vault', 'Search items', 'Search by title, username, tag or folder',
		'Folder', 'All folders', 'No folder', 'Tag',
		'All tags', 'Type', 'All types', 'Favorites only',
		'Sort by', 'Favorites first', 'Name (A to Z)', 'Name (Z to A)', 'Newest first', 'Oldest first',
		'Clear search', 'Clear filters', '%1$s of %2$s items',
		'Apply', 'Clear', 'Filter', 'No items found', 'No items match your filters. Clear the filters or add a new item.',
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
		'Edit item', 'Save item', 'Item title is required.', 'Generate password', 'More options',
		'No agent access granted yet. Grant access from an item in your vault.',
		'Paste .env text', 'Import variables', 'Copy as .env', 'Copied as .env.',
		'Imported %1$s variables (%2$s updated, %3$s lines skipped).',
		'No key=value lines found in the pasted text. Fix it or clear the field.',
		'Generate PIN', 'New secret generated and shown so you can check it. Tap Save item to keep it.', 'Add variable', 'Remove variable', 'TOTP secret (Base32, optional)',
		'Change passphrase', 'Current passphrase', 'New passphrase', 'Repeat new passphrase',
		'Your items stay encrypted with the same vault key; only the passphrase changes.', 'Freeze vault', 'Freeze this vault?', 'Freezing blocks agent tokens, claim links and key handovers until you verify your key again. Item reads still work.',
		'Freeze', 'Item saved.', 'Item deleted.', 'Vault created.',
		'Vault unlocked.', 'Passphrase changed.', 'Vault frozen.', 'A vault already exists for your account.',
		'Choose what kind of secret to store. Tap a card to open its form — nothing is saved until you tap Save item.',
		'Username and password for a website or app', 'Free text, notes and one-time codes',
		'Card number, expiry and security code', 'Name, email, phone and address',
		'Public and private key pair', 'Key=value lines for your apps and CI',
		'Show passphrase', 'Hide passphrase', 'Caps Lock is on.',
		'Dashes and spaces are optional — we tidy the key for you.',
		'Creating: %s.', 'e.g. XXXX-XXXX-XXXX-XXXX',
		'No vault found. Create your vault to get started.', 'This item was changed on the server while you were editing. Reload the list and try again.', 'The vault key-derivation settings are too weak and were refused for your protection.', 'The required public key was not found.',
		'You do not have permission to do that.', 'This item is too large to save.', 'Your vault item limit has been reached.', 'The request could not be processed. Please check your input.',
		'Your vault is frozen. Verify your key to unfreeze it.', 'Key verification failed. Please try again.', 'The requested item was not found.', 'Network error. Please check your connection and try again.',
		'Server error. Please try again later.', 'Something went wrong. Please try again.', 'That recovery key is not valid. Please check the characters and try again.', 'This one-time code setting is not supported.',
		'Copying is not available in this browser context.', 'This item could not be decrypted. It may be damaged.', 'Your session has expired. Please unlock your vault again.', 'JavaScript is required to unlock and use your vault.',
		'Select an item to view its details.',
		'Add member', 'Add people or groups', 'All items in this shared vault will be removed for everyone. This cannot be undone.', 'Shared vault', 'Shared vault created.', 'Shared vault deleted.', 'Shared vault key rotated.', 'Shared vault name', 'Shared vault renamed.', 'Copy item (keep my copy)', 'Create shared vault', 'Delete shared vault', 'Delete this shared vault?', 'Done', 'Editor', 'Group', 'Group linked.', 'Group unlinked.', 'History', 'Invitation pending', 'Item history', 'Item shared.', 'Key rotation needed', 'Link group', 'Manage shared vault', 'Manage members', 'Manager', 'Member added.', 'Member removed.', 'Members', 'Move item (remove from My Vault)', 'New shared vault', 'New shared vault name', 'No earlier versions.', 'Remove member?', 'Restore', 'Role updated.', 'Rotate shared vault key', 'Save name', 'Save to', 'Share', 'Share into', 'Share item', 'Shared vault', 'Shared vaults', 'The current version will be replaced by this earlier version. The current version stays in the history.', 'Type at least 2 characters', 'Unlink group', 'Version restored.', 'Waiting for key handover', 'You do not belong to any shared vault yet.', 'Version %s', 'Restore version %s?', 'Remove %s from this shared vault?', '1 month', '2 weeks', 'Access expires', 'Activity', 'Add at least one person or group.', 'Shared vault activity', 'Shared vault created', 'Shared vault deleted', 'Shared vault key rotated', 'Shared vault renamed', 'Expires', 'Group linked', 'Group unlinked', 'Invitation accepted', 'Key access revoked', 'Key handover completed', 'Member added', 'Member removed', 'Moving removes your personal copy.', 'Never', 'No activity yet.', 'Role updated', 'They keep whatever they could already read. The shared vault key will be rotated so they cannot read new changes.', '%s will be able to read this item.', 'Add people', 'Shared vault name is required.', 'Could not load members.', 'Expiry applies to people. Groups stay linked until you unlink them.', 'No members yet.', 'Role for %s',
		'Share via link', 'One-time links', 'One-time link', 'Link ready', 'Link copied.', 'Copy link', 'Create link',
		'Create a one-time link to this item. Whoever opens it sees the secret once.',
		'Anyone with this link can open it once. After that it stops working.',
		'Send the whole link — including the part after #. Without it, the secret cannot be opened.',
		'Link lifetime', '1 hour', '6 hours', '24 hours',
		'Passphrase for the link (optional)', 'Leave empty for no passphrase',
		'What are you sharing?', 'Text', 'Text to share', 'File (up to 2 MB)', 'Share text or file',
		'Request a secret', 'Request link',
		'Create a link someone can use to send you a secret. They encrypt on their device; the server never sees it.',
		'Waiting', 'Used', 'Landed', 'Received secrets', 'Someone sent you a secret',
		'Add to vault', 'Add to vault?', 'Secret added to your vault.', 'Received secret',
		'“%s” arrived through a request link. It will stay marked as received via link until you trust it.',
		'No links yet.', 'Revoke', 'Link revoked.', 'Via link', 'Secret',
		'This item arrived through a request link. Check it before trusting it — its links could lead anywhere.',
		'Trust this item', 'Trust this item?', 'Trust', 'Item trusted.',
		'Only trust it if you expected it and it looks right. It will stop being marked as received via link.',
		'Export and backups', 'Download .vcx', 'Export verified and downloaded.',
		'Download a signed backup file (.vcx). Everything inside stays encrypted — it only opens with your passphrase.',
		'Automatic backups', 'When enabled, a signed copy is saved to your Files while your vault is unlocked.',
		'Save backups to my Files', 'Back up every (hours)', 'Backup folder', 'Back up now',
		'Backup saved to your Files.', 'Settings saved.', 'Loading…', 'Vault item',
		// VC-11 agent grants
		'Agent access', 'Grant agent access', 'Grant access', 'Pairing code',
		'One-time pairing code from the agent device. It carries no secrets — VaultCheck uses it only to seal this access for that exact agent. Check the fingerprint matches the one the agent printed.',
		'Agent fingerprint', 'Name for this access', 'Access lifetime',
		'What the agent may see', 'Show value', 'Inject only (never returned as a value)',
		'Do not share', 'Allowed injection targets (optional)',
		'The agent may fill these fields only on the listed hosts.',
		'host header-name — one per line, e.g. internal.example.com x-vaultcheck',
		'e.g. Browser assistant on my laptop',
		'Code settings', 'Algorithm', 'Digits', 'Period (seconds)',
		'SHA-1 (most apps)', '6 digits', '8 digits',
		'Only letters A–Z and digits 2–7 are allowed in a Base32 secret.',
		'This looks short for a setup key — paste the Base32 setup key the service shows, not the 6-digit code.',
		'This is not a valid Base32 secret — only letters A–Z and digits 2–7 are allowed.',
		'Give a helper program (your AI assistant or a script) temporary access to this item only — never your whole vault. It can only use the fields you allow and can never change items; access ends automatically — or earlier if you revoke it.',
		'Run this on the agent device (needs curl and PHP)',
		'Agent setup command', 'Copy command', 'Command copied.',
		'Grant created — but these hosts did not resolve: ',
		'Agent access granted. The agent picks it up on its next pair poll.',
		'Agent access revoked.', 'No agent access granted yet.', 'Waiting to pair',
		'Granted by %s',
		'Revoking stops new fetches within a minute, but an agent may keep secrets it already fetched.',
		'7 days', '8 hours', 'Active',
		// VC-19 trusted handover (dead man's switch)
		'Trusted handover', 'Check in now', 'Checked in.', 'Veto the handover — I am here',
		'Handover vetoed — the switch is armed again.', 'Enable trusted handover',
		'No handover configured. When enabled, missing your check-in starts a veto window; silence past it releases sealed packages to your trustees.',
		'Handover armed. Name your trustees below.', 'Schedule', 'Save schedule', 'Schedule saved.',
		'Days between check-ins (7–365)', 'Warn me these many days before (comma list)',
		'Veto window in days after a missed check-in', 'Trustees', 'Add trustee',
		'No trustees yet. A trustee receives a sealed copy of your vault keys only if the switch releases.',
		're-seal needed (a key rotated)', 'Re-seal', 'Trustee removed.',
		'Handovers addressed to you', 'Re-download package', 'Claim handover', 'Claim and import',
		'Seal trustee package', 'Seal and store', 'Pick a trustee first.',
		'Trustee package sealed and stored.',
		'Your recovery key (sealed into the package)',
		'Also hand over shared vaults you manage alone:',
		'next deadline %s', 'veto until %s',
		'Import finished: %s imported, %s skipped.',
		'%s released a handover to you. Claiming imports the released items into your own vault, re-encrypted to your key.',
		'Re-seal the package for %s — new keys are sealed to their current public key.',
		'Your vault check-in was missed — the handover veto window is now open.',
		'The handover checks for silence, not for death. It releases when you stop checking in — illness, a lost account or a forgotten passphrase trigger it too. Choose an interval you can keep.',
		'Not configured', 'Armed — watching for check-ins', 'Check-in missed — veto window open',
		'Released — trustees can claim',
		'Dead man\'s switch for your vault',
		// Access door (admin)
		'App access', 'Who may open VaultCheck',
		'Open — everyone can use the app', 'Restricted — only listed people and groups',
		'Allowed users', 'Allowed groups', 'App admins',
		'Nextcloud administrators always have access. App admins can also change these settings.',
		'Access settings saved.',
		// VC-18 vault health
		'Vault health', 'Reused, weak and breached passwords', 'Analyzing your vault…',
		'%1$s logins, %2$s in shared vaults, %3$s with two-factor codes — %4$s findings',
		'No issues found — your vault looks healthy.', 'Open item',
		'Weak password — too short or too simple', 'Password unchanged for over a year',
		'Card expiry date has passed', 'Password reused across %s items',
		'Check passwords against HaveIBeenPwned breach data',
		'Only the first 5 characters of each password’s hash are sent; the password itself never leaves this device.',
		'Run breach check', 'Checking breach data…',
		'Turn on breach checking first — it is off by default to protect your privacy.',
		'Breach reports containing this password: %s. Change it everywhere it is used.',
		'No breached passwords found.', 'Breach check complete.', 'Try again',
		'Shared items need a licence seat', 'Shared items hidden',
		'Shared items stay visible until %s — afterwards they are hidden.',
		'Withheld shared entries: %s. A licence seat restores them.',
		'Open licence page',
		// AIM-04/AIM-12/AIM-16 authenticator import, dedupe and undo
		'Import from authenticator app', 'Import', 'Authenticator',
		'Paste links or an export', 'One otpauth:// link per line, or an authenticator JSON export.',
		'Choose a file', 'JSON or text export, read in this browser only.',
		'Choose a QR image', 'PNG or JPG up to 20 MB and 4096 × 4096 pixels, decoded in this browser only.',
		'Paste an export or choose a file to start.', 'Reading…', 'Reading the QR code…',
		'The %1$s export is encrypted. This app cannot decrypt it; re-export it without a password and import it again.',
		'The %1$s export format is not supported here.',
		'%1$s accounts found, %2$s selected.', '%s accounts found.',
		'%1$s of %2$s batches',
		'Line %1$s: %2$s', 'Skipped: %s', 'Accounts to import', 'Select all', 'Select none',
		'Already in your vault: %s', 'Import anyway', 'Import anyway: %s',
		'A different secret for %1$s: your vault has "%2$s". Check which one is right.',
		'HOTP · counter %s', 'Checking for duplicate one-time secrets…',
		'Duplicate check is not available in this browser.',
		'That file is too large. Use one up to 5 MB.',
		'That image type is not supported. Use a PNG or JPG.',
		'That image is too large. Use one up to 4096 × 4096 pixels and 20 MB.',
		'That image could not be read. Use a PNG or JPG screenshot of the QR code.',
		'No QR code was found in that image. Try a sharper screenshot of the QR code.',
		'The QR reader could not be loaded. Paste the link text instead.',
		'%1$s imported, %2$s failed.', 'Imported', 'Failed',
		'Imported %1$s of %2$s accounts.', 'Undo', 'Undo this import?',
		'This deletes the %s items created by the last import. Items you changed since then are kept.',
		'Undo import', 'Nothing to undo.',
		'%1$s items deleted, %2$s kept because they changed since the import.',
		'Kept because they changed since the import:', 'Could not be deleted:',
		// AIM-11 HOTP, AIM-15 skew/next code, AIM-14 backup codes, AIM-17 URI reveal, AIM-13 claim QR
		'HOTP secret (Base32)', 'HOTP counter',
		'Set this to match the service if codes stop working.',
		'The counter must be a whole number of 0 or more.',
		'Generate next code', 'Each HOTP code works once. Copy it first: generating the next code retires it.',
		'Code for counter %1$s: %2$s. The counter is now %3$s.',
		'Counter conflict: this device had %1$s, the server had %2$s. Using %3$s.',
		'Clock skew', 'Seconds offset (-300 to 300)',
		'Only change this if your codes are consistently rejected. A wrong offset makes every code wrong.',
		'Enter a whole number of seconds between -300 and 300.',
		'Clock skew set to %s seconds.', 'Clock skew reset to 0.', 'Reset',
		'Next code: %s',
		'Add backup codes', 'Backup codes', 'Backup codes: %s',
		'One code per line. Case is kept exactly as pasted.',
		'The codes are saved in an encrypted note titled "%s".',
		'A note with backup codes for this item already exists: %s. New codes are added to it.',
		'%1$s codes ready.', 'Not valid codes: %s', 'Duplicates skipped: %s.',
		'No valid codes found. Nothing is saved.', 'Save codes',
		'Some lines are not valid codes',
		'Save %1$s valid codes? These lines will not be saved: %2$s',
		'Save valid codes', 'Codes saved: %s.', 'Duplicates merged: %s.',
		'Show otpauth URI', 'Authenticate to show the otpauth URI', 'otpauth URI', 'Copy URI', 'URI copied.',
		'This URI is a permanent secret. Anyone who sees it can generate your codes. It hides after 30 seconds.',
		'URI hidden. Open it again to show it.',
		'Show QR', 'Hide QR', 'Drawing the QR code…',
		'QR code for the one-time link: %s',
		'The QR code could not be drawn. Copy the link instead.',
	];
	$vcErrorSentences = [
		'vault_exists' => 'A vault already exists for your account.',
		'vault_not_found' => 'No vault found. Create your vault to get started.',
		'version_conflict' => 'This item was changed on the server while you were editing. Reload the list and try again.',
		'item_exists' => 'An item with this name already exists here. Reload and try again.',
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
		'unlock_challenge_conflict' => 'This verification challenge changed. Request a fresh challenge and try again.',
		'member_exists' => 'That user is already a member of this shared vault.',
		'last_manager' => 'Promote another manager before removing or demoting the last one.',
		'member_conflict' => 'This shared vault changed while you were working. Reload and try again.',
		'collection_conflict' => 'This shared vault changed while you were working. Reload and try again.',
		'group_link_conflict' => 'This group link changed while you were working. Reload and try again.',
		'key_version_conflict' => 'The shared vault key has changed. Reload and try again.',
		'rotation_incomplete' => 'Key rotation is incomplete. Reload and try again.',
		'wrap_not_ready' => 'The key handover has not arrived yet. Try again later.',
		'wrap_not_pending' => 'That member already holds the shared vault key.',
		'claim_pass_required' => 'A passphrase is required for this link.',
		'claim_consumed' => 'This link was already used.',
		'claim_conflict' => 'This link changed while it was being created. Use a fresh link or try again.',
		'claim_expired' => 'This link has expired.',
		'pow_required' => 'Please try again.',
		'rate_limited' => 'Too many attempts. Please wait and try again.',
		'export_too_large' => 'The export is too large to save as a backup.',
		'export_verify_failed' => 'The export signature could not be created. Please try again.',
		'grant_invalid' => 'This agent credential is not valid.',
		'grant_expired' => 'This agent access has expired.',
		'grant_revoked' => 'This agent access was revoked.',
		'agent_conflict' => 'This agent credential conflicts with an existing one. Create it again with fresh values.',
		'ttl_exceeds_max' => 'Agent access may not exceed 7 days.',
		'dms_release_committed' => 'The handover is already released. You can still revoke a trustee.',
		'dms_release_pending' => 'This handover is not released yet.',
		'dms_config_conflict' => 'The dead man\'s switch settings changed. Reload and try again.',
		'handover_conflict' => 'This trustee package changed. Reload and try again.',
		'access_denied' => 'You do not have permission to do that.',
		'unknown_user' => 'That user does not exist.',
		'unknown_group' => 'That group does not exist.',
		'agent_token_limit' => 'All free agent slots are in use. Further agent tokens need a VaultCheck licence.',
		'license_invalid' => 'That licence key could not be verified. Check it and try again.',
		'seat_limit_exceeded' => 'All licensed mobile seats are assigned. Remove a seat or upgrade the licence.',
		'seat_required' => 'A VaultCheck licence seat is required to use shared items.',
		'seat_assign_failed' => 'The seat could not be assigned. Please try again.',
		'seat_not_found' => 'That seat assignment was not found.',
		// AIM-01/02/10 authenticator import codes + per-entry skip reasons
		'otp_uri_invalid' => 'That does not look like an authenticator link or export.',
		'otp_scheme_unknown' => 'Only authenticator links (otpauth://) and authenticator exports can be imported.',
		'otp_secret_invalid' => 'The secret in that payload is not valid Base32.',
		'otp_payload_invalid' => 'That authenticator payload is damaged or incomplete.',
		'otp_payload_too_large' => 'That payload is too large to import safely.',
		'otp_batch_mismatch' => 'These QR codes come from different exports. Start over with one export.',
		'otp_batch_incomplete' => 'Some QR codes of this export are missing. Add all of them before importing.',
		'otp_no_entries' => 'No accounts were found in that payload.',
		'otp_format_unsupported' => 'This export format is not supported. Re-export it unencrypted or from a supported app.',
		'otp_export_password_required' => 'This export is encrypted. For command-line imports the password is asked in the terminal.',
		'algo_unsupported' => 'This algorithm is not supported (only SHA-1, SHA-256 and SHA-512).',
		'digits_unsupported' => 'This code length is not supported (only 6 or 8 digits, or Steam).',
		'period_unsupported' => 'This refresh period is not supported (15 to 60 seconds).',
		'secret_invalid' => 'The secret is not valid Base32.',
		'entry_oversize' => 'This account entry is too large to import.',
		'counter_invalid' => 'This counter value is not valid.',
		'hotp_unsupported' => 'Counter-based codes (HOTP) are not supported here.',
		'steam_unsupported' => 'Steam codes are not supported here.',
	];
	$vcPlurals = [
		['%n item', '%n items'],
		['Your vault will lock in %n second.', 'Your vault will lock in %n seconds.'],
		['New code in %n second.', 'New code in %n seconds.'],
		['Import %n account', 'Import %n accounts'],
		['Skip %n account already in your vault', 'Skip %n accounts already in your vault'],
		['Imported %n item.', 'Imported %n items.'],
		['Duplicate one-time secret: %n', 'Duplicate one-time secrets: %n'],
		['%n batch is missing. Add every QR code or link of this export.', '%n batches are missing. Add every QR code or link of this export.'],
	];
$vcStrings = [];
// Placeholder msgids must be translated with '%s' args so the JS catalog
// keeps its substitution patterns (plain t() would vsprintf-fail/warn).
foreach ($vcMsgids as $vcMsgid) {
	$vcPlaceholders = substr_count($vcMsgid, '%s');
	if ($vcPlaceholders === 0 && preg_match_all('/%(\d+)\$s/', $vcMsgid, $vcPosM) > 0) {
		// Positional placeholders: feed each index its own literal token so
		// the catalog string keeps its %N$s patterns for the JS Sf() helper.
		$vcPosArgs = [];
		for ($vcI = 1; $vcI <= max(array_map('intval', $vcPosM[1])); $vcI++) {
			$vcPosArgs[] = '%' . $vcI . '$s';
		}
		$vcStrings[$vcMsgid] = (string)$l->t($vcMsgid, $vcPosArgs);
		continue;
	}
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

	<!--
		Icon sprite for JS-built choice cards (new-item picker). Server-rendered
		via the canonical IconCatalog so app-local JS never forks SVG paths;
		templates stay inert (not displayed) and are cloned on demand.
	-->
	<template data-vc-icon="login"><?php print_unescaped(IconCatalog::render('lock')); ?></template>
	<template data-vc-icon="note"><?php print_unescaped(IconCatalog::render('file-text')); ?></template>
	<template data-vc-icon="card"><?php print_unescaped(IconCatalog::render('cards')); ?></template>
	<template data-vc-icon="identity"><?php print_unescaped(IconCatalog::render('users')); ?></template>
	<template data-vc-icon="sshkey"><?php print_unescaped(IconCatalog::render('license')); ?></template>
	<template data-vc-icon="env"><?php print_unescaped(IconCatalog::render('clipboard-list')); ?></template>
	<template data-vc-icon="chevron"><?php print_unescaped(IconCatalog::render('chevron-right')); ?></template>
	<template data-vc-icon="review"><?php print_unescaped(IconCatalog::render('review')); ?></template>
	<template data-vc-icon="copy"><?php print_unescaped(IconCatalog::render('copy')); ?></template>

	<!-- Locked state: passphrase unlock + recovery-key alternative -->
	<section id="vc-locked" class="vc-auth" hidden aria-labelledby="vc-locked-title">
		<div class="vc-auth__card">
			<div class="vc-auth__head">
				<span class="vc-auth__icon" aria-hidden="true"><?php print_unescaped(IconCatalog::render('lock', 'vc-icon vc-auth__icon-svg')); ?></span>
				<h2 id="vc-locked-title"><?php p($l->t('Unlock your vault')); ?></h2>
			</div>

			<form id="vc-unlock-form" novalidate> <!-- form-rhythm:ok vc-auth card owns the rhythm -->
				<p class="vc-auth__hint"><?php p($l->t('Enter your vault passphrase to unlock your items.')); ?></p>
				<p class="vc-auth__error" id="vc-unlock-error" role="alert" hidden></p>
				<div class="vc-field">
					<label class="vc-label" for="vc-unlock-passphrase"><?php p($l->t('Vault passphrase')); ?></label>
					<div class="vc-pass-wrap">
						<input class="vc-input" id="vc-unlock-passphrase" name="passphrase" type="password"
							autocomplete="current-password" required aria-describedby="vc-unlock-caps" />
						<button type="button" class="vc-pass-toggle" id="vc-unlock-toggle" aria-pressed="false"
							aria-controls="vc-unlock-passphrase" aria-label="<?php p($l->t('Show passphrase')); ?>">
							<?php print_unescaped(IconCatalog::render('review', 'vc-icon vc-pass-toggle__icon')); ?>
						</button>
					</div>
					<p class="vc-auth__caps" id="vc-unlock-caps" hidden><?php p($l->t('Caps Lock is on.')); ?></p>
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

			<form id="vc-unlock-recovery-form" novalidate hidden> <!-- form-rhythm:ok vc-auth card owns the rhythm -->
				<p class="vc-auth__hint"><?php p($l->t('Enter the 32-character recovery key you saved when creating your vault.')); ?></p>
				<p class="vc-auth__error" id="vc-unlock-recovery-error" role="alert" hidden></p>
				<div class="vc-field">
					<label class="vc-label" for="vc-unlock-recovery-key"><?php p($l->t('Recovery key')); ?></label>
					<input class="vc-input" id="vc-unlock-recovery-key" name="recovery_key" type="text"
						autocomplete="off" autocapitalize="characters" spellcheck="false" required
						placeholder="<?php p($l->t('e.g. XXXX-XXXX-XXXX-XXXX')); ?>" />
					<p class="vc-auth__caps"><?php p($l->t('Dashes and spaces are optional — we tidy the key for you.')); ?></p>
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
			<form id="vc-init-form" novalidate> <!-- form-rhythm:ok vc-auth card owns the rhythm -->
				<div class="vc-auth__head">
					<span class="vc-auth__icon" aria-hidden="true"><?php print_unescaped(IconCatalog::render('shield', 'vc-icon vc-auth__icon-svg')); ?></span>
					<h2 id="vc-init-title"><?php p($l->t('Create your vault')); ?></h2>
				</div>
				<p class="vc-auth__hint"><?php p($l->t('Choose a strong passphrase. You cannot recover your vault without it or your recovery key.')); ?></p>
				<p class="vc-auth__error" id="vc-init-error" role="alert" hidden></p>
				<div class="vc-field">
					<label class="vc-label" for="vc-init-passphrase"><?php p($l->t('Passphrase')); ?></label>
					<div class="vc-pass-wrap">
						<input class="vc-input" id="vc-init-passphrase" name="passphrase" type="password"
							autocomplete="new-password" required aria-describedby="vc-meter-label vc-init-caps" />
						<button type="button" class="vc-pass-toggle" id="vc-init-toggle" aria-pressed="false"
							aria-controls="vc-init-passphrase" aria-label="<?php p($l->t('Show passphrase')); ?>">
							<?php print_unescaped(IconCatalog::render('review', 'vc-icon vc-pass-toggle__icon')); ?>
						</button>
					</div>
					<p class="vc-auth__caps" id="vc-init-caps" hidden><?php p($l->t('Caps Lock is on.')); ?></p>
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
					<div class="vc-pass-wrap">
						<input class="vc-input" id="vc-init-passphrase-confirm" name="passphrase_confirm" type="password"
							autocomplete="new-password" required />
						<button type="button" class="vc-pass-toggle" id="vc-init-confirm-toggle" aria-pressed="false"
							aria-controls="vc-init-passphrase-confirm" aria-label="<?php p($l->t('Show passphrase')); ?>">
							<?php print_unescaped(IconCatalog::render('review', 'vc-icon vc-pass-toggle__icon')); ?>
						</button>
					</div>
				</div>
				<div class="vc-auth__actions">
					<button type="submit" class="vc-btn vc-btn--primary vc-btn--large" id="vc-init-submit">
						<?php p($l->t('Create vault')); ?>
					</button>
				</div>
			</form>

			<div id="vc-init-recovery" hidden>
				<div class="vc-auth__head">
					<span class="vc-auth__icon" aria-hidden="true"><?php print_unescaped(IconCatalog::render('license', 'vc-icon vc-auth__icon-svg')); ?></span>
					<h2 id="vc-init-recovery-title"><?php p($l->t('Save your recovery key')); ?></h2>
				</div>
				<div class="vc-recovery">
					<div class="vc-recovery__groups" id="vc-recovery-groups" role="group"
						aria-label="<?php p($l->t('Recovery key')); ?>"></div>
					<button type="button" class="vc-btn vc-btn--secondary" id="vc-recovery-copy">
						<?php p($l->t('Copy recovery key')); ?>
					</button>
				</div>
				<p class="vc-auth__hint"><?php p($l->t('Write down this recovery key and keep it somewhere safe. You will need it if you forget your passphrase. It is shown only once.')); ?></p>
				<form id="vc-init-recovery-form" novalidate> <!-- form-rhythm:ok vc-auth card owns the rhythm -->
					<p class="vc-auth__error" id="vc-init-recovery-error" role="alert" hidden></p>
					<p class="vc-auth__hint">
						<span id="vc-recovery-confirm-hint"><?php p($l->t('Re-type one group to confirm you saved it.')); ?></span>
					</p>
					<div class="vc-field">
						<label class="vc-label" id="vc-recovery-confirm-label" for="vc-recovery-confirm-input"></label>
						<input class="vc-input" id="vc-recovery-confirm-input" name="recovery_group" type="text"
							autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="8"
							aria-describedby="vc-recovery-confirm-hint" required />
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
		<section class="vc-card vc-filter-panel" id="vc-filter-panel" aria-labelledby="vc-filter-title">
			<header class="vc-filter-panel__head">
				<h2 id="vc-filter-title"><?php p($l->t('Filter')); ?></h2>
			</header>
			<div class="vc-filter-panel__body">
				<form class="vc-filter-panel__form" id="vc-filter-form" role="search" aria-label="<?php p($l->t('Filter')); ?>" novalidate>
					<div class="vc-filter-grid vc-filter-grid--overview">
						<div class="vc-filter-field vc-filter-field--search">
							<label class="vc-filter-field__label" for="vc-filter-q"><?php p($l->t('Search items')); ?></label>
							<div class="vc-filter-field__control">
								<input class="vc-input" id="vc-filter-q" name="q" type="search"
									placeholder="<?php p($l->t('Search by title, username, tag or folder')); ?>"
									autocomplete="off" />
								<button type="button" class="vc-btn vc-btn--secondary vc-filter-search-clear" id="vc-filter-q-clear"
									aria-label="<?php p($l->t('Clear search')); ?>" hidden>&times;</button>
							</div>
						</div>
						<div class="vc-filter-field" id="vc-filter-folder-field">
							<label class="vc-filter-field__label" for="vc-filter-folder"><?php p($l->t('Folder')); ?></label>
							<div class="vc-filter-field__control">
								<select class="vc-select" id="vc-filter-folder" name="folder">
									<option value=""><?php p($l->t('All folders')); ?></option>
								</select>
							</div>
						</div>
						<div class="vc-filter-field" id="vc-filter-tag-field">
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
				</form>
				<!-- Recipe B (§3.6c) composed inside the Recipe A panel: one
				     filter band (vaults-first slice 2026-12-15). The single
				     "clear everything" owner is the chips' Clear all. -->
				<div class="vc-quick-filters" id="vc-type-pills">
					<span class="vc-quick-filters__label" id="vc-type-pills-label"><?php p($l->t('Type')); ?></span>
					<div class="vc-filter-bar" id="vc-filter-type-bar" role="radiogroup" aria-labelledby="vc-type-pills-label">
						<button type="button" class="vc-filter" data-value="" aria-pressed="true"><?php p($l->t('All types')); ?></button>
						<button type="button" class="vc-filter" data-value="login" aria-pressed="false"><?php p($l->t('Logins')); ?></button>
						<button type="button" class="vc-filter" data-value="note" aria-pressed="false"><?php p($l->t('Secure notes')); ?></button>
						<button type="button" class="vc-filter" data-value="card" aria-pressed="false"><?php p($l->t('Cards')); ?></button>
						<button type="button" class="vc-filter" data-value="identity" aria-pressed="false"><?php p($l->t('Identities')); ?></button>
						<button type="button" class="vc-filter" data-value="sshkey" aria-pressed="false"><?php p($l->t('SSH keys')); ?></button>
						<button type="button" class="vc-filter" data-value="env" aria-pressed="false"><?php p($l->t('Environment')); ?></button>
					</div>
				</div>
			</div>
		</section>
		<div class="vc-workspace">
			<div class="vc-list-pane">
				<div class="vc-list-head">
					<h2 class="vc-list-head__title" id="vc-list-title"><?php p($l->t('All items')); ?></h2>
					<span class="vc-badge vc-badge--neutral" id="vc-vault-role-badge" hidden>
						<span class="vc-badge__label" id="vc-vault-role-label"></span>
					</span>
					<span class="vc-list-head__count" id="vc-list-count" aria-live="polite"></span>
					<span class="vc-badge vc-badge--neutral" id="vc-lock-badge" hidden>
						<span class="vc-badge__label"><?php p($l->t('Vault locked. Unlock to continue.')); ?></span>
					</span>
					<div class="vc-list-head__actions">
						<button type="button" class="vc-btn vc-btn--secondary vc-btn--small" id="vc-vault-people" hidden>
							<?php p($l->t('Manage members')); ?>
						</button>
						<div class="vc-filter-field">
							<label class="vc-filter-field__label" for="vc-filter-sort"><?php p($l->t('Sort by')); ?></label>
							<div class="vc-filter-field__control">
								<select class="vc-select" id="vc-filter-sort" name="sort">
									<option value="fav" selected><?php p($l->t('Favorites first')); ?></option>
									<option value="titleAsc"><?php p($l->t('Name (A to Z)')); ?></option>
									<option value="titleDesc"><?php p($l->t('Name (Z to A)')); ?></option>
									<option value="newest"><?php p($l->t('Newest first')); ?></option>
									<option value="oldest"><?php p($l->t('Oldest first')); ?></option>
								</select>
							</div>
						</div>
					</div>
				</div>
				<div class="vc-filter-summary" id="vc-filter-summary" data-filter-summary hidden></div>

				<?php
				$vcLicenseUrl = '#';
				if (!empty($_['urlGenerator'])) {
					try {
						$vcLicenseUrl = $_['urlGenerator']->linkToRoute('vaultcheck.page.license');
					} catch (\Throwable $e) {
						$vcLicenseUrl = '#';
					}
				}
				?>
				<div class="vc-callout vc-callout--warning" id="vc-seat-banner" role="status" hidden>
					<strong id="vc-seat-banner-title"></strong>
					<span id="vc-seat-banner-body"></span>
					<a class="vc-btn vc-btn--ghost" id="vc-seat-banner-link" href="<?php p($vcLicenseUrl); ?>">
						<?php p($l->t('Open licence page')); ?>
					</a>
				</div>



				<ul class="vc-item-list" id="vc-item-list"></ul>

				<div class="vc-empty-state" id="vc-empty" hidden>
					<h3 class="vc-empty-state__title" id="vc-empty-title"></h3>
					<p class="vc-empty-state__text" id="vc-empty-text"></p>
					<button type="button" class="vc-btn vc-btn--primary" id="vc-empty-add">
						<?php p($l->t('Add item')); ?>
					</button>
				</div>

			</div>
		</div>
	</section>

	<div id="vc-status-live" class="vc-sr-only" role="status" aria-live="polite" aria-atomic="true"></div>
</section>

<script type="application/json" id="vc-strings-json"><?php print_unescaped($vcStringsJson); ?></script>

<?php require __DIR__ . '/common/page-end.php'; ?>
