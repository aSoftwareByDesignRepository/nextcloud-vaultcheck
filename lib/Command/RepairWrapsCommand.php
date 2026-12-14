<?php

declare(strict_types=1);

/**
 * `occ vaultcheck:repair-wraps` — ARCH-14 compensating path.
 *
 * Rotation is a single DB transaction, so a partial rotation should never
 * commit. This command is the operator's detector for wrap-state drift that
 * *cannot* be fixed by re-sealing server-side (the server never holds the
 * collection key plaintext):
 *
 *   - members whose wrapped_ck is empty (unsealable → locked out)
 *   - items whose wrapped_cek is empty (undecryptable)
 *   - collections still flagged rotation_pending
 *
 * Repair = re-arm rotation_pending on the affected collection so the next
 * manager unlock re-runs the full rotation ceremony client-side. The command
 * NEVER reads or rewrites ciphertext — re-seal only happens client-side
 * where the key lives.
 */

namespace OCA\VaultCheck\Command;

use OCA\VaultCheck\Db\CollectionMapper;
use OCA\VaultCheck\Db\CollMemberMapper;
use OCA\VaultCheck\Db\ItemMapper;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

class RepairWrapsCommand extends Command
{
	public function __construct(
		private readonly CollectionMapper $collections,
		private readonly CollMemberMapper $members,
		private readonly ItemMapper $items,
	) {
		parent::__construct();
	}

	protected function configure(): void
	{
		$this
			->setName('vaultcheck:repair-wraps')
			->setDescription(
				'Detect broken key-wrap state (empty member/item wraps, stale rotation flags) '
				. 'and re-arm rotation_pending so the next manager unlock re-rotates. '
				. 'Never touches ciphertext.'
			)
			->addOption('collection', 'c', InputOption::VALUE_REQUIRED, 'Limit the scan to one collection id')
			->addOption('dry-run', null, InputOption::VALUE_NONE, 'Report only, do not re-arm rotation_pending');
	}

	protected function execute(InputInterface $input, OutputInterface $output): int
	{
		$io = new SymfonyStyle($input, $output);
		$dryRun = (bool)$input->getOption('dry-run');
		$only = $input->getOption('collection');

		$colls = $this->collections->findAllActive();
		if ($only !== null && $only !== '') {
			$colls = array_values(array_filter($colls, static fn ($c) => (int)$c->getId() === (int)$only));
			if ($colls === []) {
				$io->error('No active collection with id ' . (string)$only);
				return Command::FAILURE;
			}
		}

		$broken = 0;
		$rearmed = 0;
		foreach ($colls as $coll) {
			$collId = (int)$coll->getId();
			$problems = [];

			if ((int)$coll->getRotationPending() === 1) {
				$problems[] = 'rotation_pending already set (a member changed since last rotation)';
			}
			foreach ($this->members->findByCollection($collId) as $m) {
				if ($m->getStatus() === 'active' && ($m->getWrappedCk() === null || $m->getWrappedCk() === '')) {
					$problems[] = 'active member ' . $m->getUid() . ' has an empty wrapped_ck';
				}
			}
			foreach ($this->items->findByCollection($collId) as $item) {
				if ((int)$item->getTombstone() === 1) {
					continue;
				}
				$cek = $item->getWrappedCek();
				if ($cek === null || $cek === '') {
					$problems[] = 'live item ' . $item->getItemId() . ' has an empty wrapped_cek';
				}
			}

			if ($problems === []) {
				continue;
			}
			$broken++;
			$io->writeln('Collection #' . $collId . ' (key_version ' . (int)$coll->getKeyVersion() . '):');
			foreach ($problems as $p) {
				$io->writeln('  - ' . $p);
			}
			if (!$dryRun) {
				$this->collections->setRotationPendingFlag($collId, 1);
				$rearmed++;
			}
		}

		if ($broken === 0) {
			$io->success('No broken wrap state found (' . count($colls) . ' collection(s) scanned).');
			return Command::SUCCESS;
		}
		if ($dryRun) {
			$io->warning($broken . ' collection(s) have broken wrap state (dry-run — nothing changed).');
		} else {
			$io->success(
				$rearmed . ' collection(s) re-armed for rotation. '
				. 'The next manager unlock re-seals every member and item client-side.'
			);
		}
		return Command::SUCCESS;
	}
}
