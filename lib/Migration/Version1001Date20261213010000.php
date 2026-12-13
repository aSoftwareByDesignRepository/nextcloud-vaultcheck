<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Migration;

use Closure;
use OCP\DB\ISchemaWrapper;
use OCP\Migration\IOutput;
use OCP\Migration\SimpleMigrationStep;

/**
 * Slice 2 schema (VC-08/VC-09/VC-15): collections, memberships, group
 * links, item revisions, and the collection-zone column on items.
 *
 * - vc_collection: name_ct only (name encrypted under CK, VC-08)
 * - vc_coll_member: one row per (collection, uid); role + source
 *   (direct|group) + status (pending|active|removed) + wrapped_ck seal
 * - vc_coll_group: group→collection role grants (VC-09)
 * - vc_item_rev: prior ciphertext history, 10 revs/item (VC-15)
 * - vc_item.collection_id: NULL = personal zone (uid = author)
 */
class Version1001Date20261213010000 extends SimpleMigrationStep
{
	public function changeSchema(IOutput $output, Closure $schemaClosure, array $options): ?ISchemaWrapper
	{
		/** @var ISchemaWrapper $schema */
		$schema = $schemaClosure();

		if (!$schema->hasTable('vc_collection')) {
			$t = $schema->createTable('vc_collection');
			$t->addColumn('id', 'bigint', ['autoincrement' => true, 'notnull' => true]);
			$t->addColumn('name_ct', 'text', ['notnull' => true]);
			$t->addColumn('key_version', 'integer', ['notnull' => true, 'default' => 1]);
			$t->addColumn('created_by', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('rotation_pending', 'integer', ['notnull' => true, 'default' => 0]);
			$t->addColumn('idem_key', 'string', ['notnull' => false, 'length' => 64]);
			$t->addColumn('tombstone', 'integer', ['notnull' => true, 'default' => 0]);
			$t->addColumn('deleted_at', 'datetime', ['notnull' => false]);
			$t->addColumn('created_at', 'datetime', ['notnull' => true]);
			$t->addColumn('updated_at', 'datetime', ['notnull' => true]);
			$t->setPrimaryKey(['id'], 'vc_collection_pk');
			$t->addUniqueIndex(['created_by', 'idem_key'], 'vc_coll_idem_uq');
			$t->addIndex(['created_by'], 'vc_coll_creator_idx');
		}

		if (!$schema->hasTable('vc_coll_member')) {
			$t = $schema->createTable('vc_coll_member');
			$t->addColumn('id', 'bigint', ['autoincrement' => true, 'notnull' => true]);
			$t->addColumn('collection_id', 'bigint', ['notnull' => true]);
			$t->addColumn('uid', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('role', 'string', ['notnull' => true, 'length' => 16, 'default' => 'viewer']);
			$t->addColumn('wrapped_ck', 'text', ['notnull' => false]);
			$t->addColumn('status', 'string', ['notnull' => true, 'length' => 16, 'default' => 'pending']);
			$t->addColumn('source', 'string', ['notnull' => true, 'length' => 16, 'default' => 'direct']);
			$t->addColumn('added_by', 'string', ['notnull' => false, 'length' => 64]);
			$t->addColumn('expires_at', 'datetime', ['notnull' => false]);
			$t->addColumn('version', 'integer', ['notnull' => true, 'default' => 1]);
			$t->addColumn('created_at', 'datetime', ['notnull' => true]);
			$t->addColumn('acked_at', 'datetime', ['notnull' => false]);
			$t->addColumn('updated_at', 'datetime', ['notnull' => true]);
			$t->setPrimaryKey(['id'], 'vc_coll_member_pk');
			$t->addUniqueIndex(['collection_id', 'uid'], 'vc_coll_member_uq');
			$t->addIndex(['uid', 'status'], 'vc_coll_member_uid_idx');
			$t->addIndex(['collection_id', 'status'], 'vc_coll_member_coll_idx');
			$t->addIndex(['expires_at'], 'vc_coll_member_exp_idx');
		}

		if (!$schema->hasTable('vc_coll_group')) {
			$t = $schema->createTable('vc_coll_group');
			$t->addColumn('id', 'bigint', ['autoincrement' => true, 'notnull' => true]);
			$t->addColumn('collection_id', 'bigint', ['notnull' => true]);
			$t->addColumn('gid', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('role', 'string', ['notnull' => true, 'length' => 16, 'default' => 'viewer']);
			$t->addColumn('added_by', 'string', ['notnull' => false, 'length' => 64]);
			$t->addColumn('created_at', 'datetime', ['notnull' => true]);
			$t->setPrimaryKey(['id'], 'vc_coll_group_pk');
			$t->addUniqueIndex(['collection_id', 'gid'], 'vc_coll_group_uq');
			$t->addIndex(['gid'], 'vc_coll_group_gid_idx');
		}

		if (!$schema->hasTable('vc_item_rev')) {
			$t = $schema->createTable('vc_item_rev');
			$t->addColumn('id', 'bigint', ['autoincrement' => true, 'notnull' => true]);
			$t->addColumn('collection_id', 'bigint', ['notnull' => false]);
			$t->addColumn('item_id', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('version', 'integer', ['notnull' => true]);
			$t->addColumn('aad', 'string', ['notnull' => true, 'length' => 128]);
			$t->addColumn('ciphertext', 'text', ['notnull' => true]);
			$t->addColumn('wrapped_cek', 'text', ['notnull' => true]);
			$t->addColumn('saved_at', 'datetime', ['notnull' => true]);
			$t->setPrimaryKey(['id'], 'vc_item_rev_pk');
			$t->addIndex(['collection_id', 'item_id', 'version'], 'vc_item_rev_idx');
			$t->addIndex(['saved_at'], 'vc_item_rev_ts_idx');
		}

		if ($schema->hasTable('vc_item')) {
			$item = $schema->getTable('vc_item');
			if (!$item->hasColumn('collection_id')) {
				$item->addColumn('collection_id', 'bigint', ['notnull' => false]);
				$item->addIndex(['collection_id', 'updated_at', 'id'], 'vc_item_coll_idx');
				$item->addUniqueIndex(['collection_id', 'item_id'], 'vc_item_ci_uq');
			}
		}

		return $schema;
	}
}
