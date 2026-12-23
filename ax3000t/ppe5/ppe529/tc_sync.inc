// SPDX-License-Identifier: GPL-2.0-only
/* PPE5.18 fault-injected TC <-> real ppe53 owner synchronization.
 * The whole TC mutex serializes normal commands; these hooks inject the
 * conflicting mutation/reset at the real owner boundary to exercise the
 * defensive path in the actual C driver without touching hardware.
 */
enum sync_kind {
	SYNC_REPLACE_CONFLICT,
	SYNC_DESTROY_CONFLICT,
	SYNC_DESTROY_STORED,
	SYNC_REPLACE_NONCONF,
	SYNC_DESTROY_NONCONF,
	SYNC_REPLACE_L2,
	SYNC_PREPARE_TC,
	SYNC_PREPARE_RESET,
	SYNC_RESET,
	SYNC_RESET_DISABLE,
	SYNC_RESET_OTHER,
	SYNC_POLICY,
	SYNC_POLICY_NESTED,
};

struct sync_counts {
	u64 tc_replace, tc_destroy, reset, policy;
};

static enum sync_kind sync_kind;
static struct mtk_flow_entry sync_entry;
static struct ppe57_diag sync_diag;
static bool sync_hook_ran;

static void sync_get_counts(struct sync_counts *c)
{
	ppe53_revoke_stats(&c->tc_replace, &c->tc_destroy, &c->reset, &c->policy);
}

static void sync_prepare_entry(void)
{
	memset(&sync_entry, 0, sizeof(sync_entry));
	sync_entry.type = MTK_FLOW_TYPE_L4;
	sync_entry.hash = 0xffff;
	sync_entry.wed_index = -1;
}

static void sync_conflict_key(void)
{
	sync_prepare_entry();
	/* leg[0].key is the exact 5T key whose bucket owns the real lease. */
	spin_lock_bh(&ppe_lock);
	assert(ppe53_owner && ppe53_owner->published == PPE53_COUNT);
	sync_entry.data = ppe53_owner->leg[0].key;
	spin_unlock_bh(&ppe_lock);
}

static void sync_nonconf_key(void)
{
	u32 port;

	sync_prepare_entry();
	for (port = 1; port < 65535; port++) {
		struct mtk_foe_entry e = {};

		e.ib1 = FIELD_PREP(MTK_FOE_IB1_PACKET_TYPE_V2,
				   MTK_PPE_PKT_TYPE_IPV4_HNAPT);
		assert(!mtk_foe_entry_set_ipv4_tuple(&eth, &e, false,
						     htonl(0x0a000001), htons(12345),
						     htonl(0x0a000002), htons(port)));
		if (!ppe53_owner ||
		    !ppe53_tc_reserved(ppe53_owner,
				       mtk_ppe_hash_entry(&eth, &e) / 4)) {
			sync_entry.data = e;
			return;
		}
	}
	abort();
}

static void sync_hook(void)
{
	if (!ppe518_sched_hook && !ppe518_resolve_hook)
		return;
	if (!ppe53_owner)
		return;
	ppe518_sched_hook = NULL;
	ppe518_resolve_hook = NULL;
	sync_hook_ran = true;
	switch (sync_kind) {
	case SYNC_REPLACE_CONFLICT:
		/* Normal TC commands are excluded by the whole mutex; assert it
		 * before injecting the conflicting mutation at the boundary.
		 */
		assert(!ppe53_tc_trylock());
		sync_conflict_key();
		ppe515_tc_change(&engines[0], &sync_entry, false);
		assert(!ppe53_owner);
		break;
	case SYNC_DESTROY_CONFLICT:
		sync_conflict_key();
		ppe515_tc_change(&engines[1], &sync_entry, true);
		assert(!ppe53_owner);
		break;
	case SYNC_DESTROY_STORED:
		sync_nonconf_key();
		spin_lock_bh(&ppe_lock);
		sync_entry.hash = ppe53_owner->leg[0].hit.slot & ~3U;
		spin_unlock_bh(&ppe_lock);
		ppe515_tc_change(&engines[0], &sync_entry, true);
		assert(!ppe53_owner);
		break;
	case SYNC_REPLACE_NONCONF:
		sync_nonconf_key();
		ppe515_tc_change(&engines[0], &sync_entry, false);
		assert(ppe53_owner && !strcmp(trace, "TR"));
		break;
	case SYNC_DESTROY_NONCONF:
		sync_nonconf_key();
		sync_entry.hash = 0xffff;
		ppe515_tc_change(&engines[1], &sync_entry, true);
		assert(ppe53_owner && !strcmp(trace, "TR"));
		break;
	case SYNC_REPLACE_L2:
		sync_prepare_entry();
		sync_entry.data.ib1 = FIELD_PREP(MTK_FOE_IB1_PACKET_TYPE_V2,
						 MTK_PPE_PKT_TYPE_BRIDGE);
		ppe515_tc_change(&engines[0], &sync_entry, false);
		assert(!ppe53_owner);
		break;
	case SYNC_PREPARE_TC:
		sync_prepare_entry();
		sync_entry.data.ib1 = FIELD_PREP(MTK_FOE_IB1_PACKET_TYPE_V2,
						 MTK_PPE_PKT_TYPE_IPV4_HNAPT);
		ppe515_tc_change(&engines[0], &sync_entry, false);
		assert(!ppe53_owner && !events && !nwmb && !ndma);
		break;
	case SYNC_PREPARE_RESET:
		ppe515_reset(&eth);
		assert(!ppe53_owner && !events && !nwmb && !ndma);
		break;
	case SYNC_RESET:
		ppe515_reset(&eth);
		assert(!ppe53_owner);
		break;
	case SYNC_RESET_DISABLE:
		mtk_6rd_disable(&engines[0]);
		assert(!ppe53_owner);
		break;
	case SYNC_POLICY:
		{
			u32 token = nf_ingress_diag_batch_begin();

			assert(token);
			nf_ingress_diag_fence_end();
			assert(!nf_ingress_diag_epoch());
			assert(!ppe53_owner);
			assert(nf_ingress_diag_batch_end(token));
			assert(!nf_ingress_diag_batch_end(token));
			assert(nf_ingress_diag_epoch());
		}
		break;
	case SYNC_POLICY_NESTED:
		{
			u32 token;

			assert(!nf_ingress_diag_fence_begin());
			token = nf_ingress_diag_batch_begin();
			assert(token);
			assert(!nf_ingress_diag_epoch());
			assert(!ppe53_owner);
			assert(nf_ingress_diag_batch_end(token));
			assert(!nf_ingress_diag_batch_end(token));
			assert(!nf_ingress_diag_epoch());
			nf_ingress_diag_fence_end();
			assert(nf_ingress_diag_epoch());
		}
		break;
	case SYNC_RESET_OTHER:
		{
			struct mtk_eth other = {};

			ppe515_reset(&other);
		}
		assert(ppe53_owner && !strcmp(trace, "TR"));
		break;
	}
}

static void sync_check(enum sync_kind kind, bool at_resolve, int expect_rc,
		       const char *expect_detail, u64 d_replace, u64 d_destroy,
		       u64 d_reset, u64 d_policy)
{
	struct sync_counts c0, c1;
	u64 seq0;
	int rc;

	setup(2);
	ppe56_lab_armed = 1;
	sync_kind = kind;
	sync_hook_ran = false;
	memset(&sync_entry, 0, sizeof(sync_entry));
	memset(&sync_diag, 0, sizeof(sync_diag));
	in.diag = &sync_diag;
	sync_get_counts(&c0);
	seq0 = ppe53_events_seq();
	if (at_resolve)
		ppe518_resolve_hook = sync_hook;
	else
		ppe518_sched_hook = sync_hook;
	rc = ppe53_engine_run(&eth, &in, resolve);
	ppe518_resolve_hook = NULL;
	ppe518_sched_hook = NULL;
	ppe56_lab_armed = 0;
	assert(rc == expect_rc);
	assert(sync_hook_ran && !ppe53_owner && !ppe_lock && !tc &&
	       !armed && !busy && !ppe53_quarantine);
	assert(ppe53_events_seq() == seq0 +
	       ((kind == SYNC_POLICY || kind == SYNC_POLICY_NESTED) ? 1 : 0));
	sync_get_counts(&c1);
	assert(c1.tc_replace - c0.tc_replace == d_replace);
	assert(c1.tc_destroy - c0.tc_destroy == d_destroy);
	assert(c1.reset - c0.reset == d_reset);
	assert(c1.policy - c0.policy == d_policy);
	if (at_resolve) {
		assert(!events && !nwmb && !ndma && !*trace);
	} else {
		assert(!strcmp(trace, "TRrt") && events == 4);
	}
	if (expect_detail) {
		assert(!strcmp(sync_diag.reason ?: "", "revoked"));
		assert(!strcmp(sync_diag.detail ?: "", expect_detail));
	} else {
		assert(!sync_diag.reason);
	}
}

static void batch_token_tests(void)
{
	typeof(nf_lease) saved;
	struct nf_hook_ops ops = { .hooknum = NF_NETDEV_INGRESS,
				   .pf = NFPROTO_NETDEV };
	u32 a, b, c, d;

	assert(!nf_lease.pending && !nf_lease.fences);
	for (int i = 0; i < NF_INGRESS_BATCH_SLOTS; i++)
		assert(!nf_lease.batch_tokens[i]);

	/* Explicit token; unpaired/double/zero end touches nothing. */
	a = nf_ingress_diag_batch_begin();
	assert(a && nf_lease.pending == 1 && !nf_ingress_diag_epoch());
	assert(!nf_ingress_diag_batch_end(0));
	assert(!nf_ingress_diag_batch_end(a + 0x1000));
	assert(nf_lease.pending == 1);
	assert(nf_ingress_diag_batch_end(a));
	assert(nf_lease.pending == 0 && nf_ingress_diag_epoch());
	assert(!nf_ingress_diag_batch_end(a));
	assert(!nf_ingress_diag_batch_end(a));
	assert(nf_lease.pending == 0 && nf_ingress_diag_epoch());

	/* End of one token cannot consume a concurrent fence or hook pending. */
	a = nf_ingress_diag_batch_begin();
	assert(a);
	assert(!nf_ingress_diag_fence_begin());
	assert(nf_lease.pending == 2 && nf_lease.fences == 1);
	assert(!nf_ingress_diag_batch_end(0xdeadbeef));
	assert(!nf_ingress_diag_batch_end(0));
	assert(nf_lease.pending == 2 && nf_lease.fences == 1);
	assert(nf_ingress_diag_batch_end(a));
	assert(nf_lease.pending == 1 && nf_lease.fences == 1);
	assert(!nf_ingress_diag_batch_end(a));
	assert(nf_lease.pending == 1 && nf_lease.fences == 1);
	assert(!nf_ingress_diag_epoch());
	nf_ingress_diag_fence_end();
	assert(nf_lease.pending == 0 && nf_lease.fences == 0);
	assert(nf_ingress_diag_epoch());

	assert(nf_lease_begin(&init_net, &ops, 1));
	assert(nf_lease.pending == 1);
	assert(!nf_ingress_diag_batch_end(0x12345678));
	assert(nf_lease.pending == 1);
	nf_lease_end();
	assert(!nf_lease.pending);

	/* Two live tokens are independent and distinct. */
	a = nf_ingress_diag_batch_begin();
	b = nf_ingress_diag_batch_begin();
	assert(a && b && a != b && nf_lease.pending == 2);
	assert(nf_ingress_diag_batch_end(a));
	assert(!nf_ingress_diag_batch_end(a));
	assert(nf_lease.pending == 1);
	assert(nf_ingress_diag_batch_end(b));
	assert(!nf_lease.pending && nf_ingress_diag_batch_end(0) == false);

	/* Fixed slots saturate fail-closed without corrupting prior pending. */
	saved = nf_lease;
	a = nf_ingress_diag_batch_begin();
	b = nf_ingress_diag_batch_begin();
	c = nf_ingress_diag_batch_begin();
	d = nf_ingress_diag_batch_begin();
	assert(a && b && c && d && a != b && a != c && a != d &&
	       b != c && b != d && c != d);
	assert(nf_lease.pending == NF_INGRESS_BATCH_SLOTS);
	assert(!nf_ingress_diag_batch_begin());
	assert(nf_lease.pending == NF_INGRESS_BATCH_SLOTS);
	assert(nf_lease.serial == U64_MAX && nf_lease.epoch == U64_MAX);
	assert(nf_ingress_diag_batch_end(a));
	assert(nf_ingress_diag_batch_end(b));
	assert(nf_ingress_diag_batch_end(c));
	assert(nf_ingress_diag_batch_end(d));
	assert(!nf_lease.pending);
	nf_lease = saved;

	/* pending saturation is terminal and takes no token. */
	saved = nf_lease;
	nf_lease.pending = UINT_MAX;
	assert(!nf_ingress_diag_batch_begin());
	assert(nf_lease.pending == UINT_MAX &&
	       nf_lease.serial == U64_MAX && nf_lease.epoch == U64_MAX);
	nf_lease = saved;

	/* A token cannot be reused until the 32-bit token space wraps. */
	a = nf_ingress_diag_batch_begin();
	assert(nf_ingress_diag_batch_end(a));
	b = nf_ingress_diag_batch_begin();
	assert(b && b != a && nf_ingress_diag_batch_end(b));
	assert(!nf_lease.pending && !nf_lease.fences);
	puts("PASS token-safe batch begin/end: fixed slots, double/unpaired/fence/hook isolation, saturation fail-closed");
}

static void tc_sync_tests(void)
{
	struct sync_counts c0, c1;

	batch_token_tests();

	/* No owner: reset and TC change must not invent writes or counts. */
	setup(2);
	sync_prepare_entry();
	sync_entry.data.ib1 = FIELD_PREP(MTK_FOE_IB1_PACKET_TYPE_V2,
					 MTK_PPE_PKT_TYPE_IPV4_HNAPT);
	sync_get_counts(&c0);
	memcpy(before, ram, sizeof(ram));
	ppe515_tc_change(&engines[0], &sync_entry, false);
	ppe515_reset(&eth);
	sync_get_counts(&c1);
	assert(!memcmp(before, ram, sizeof(ram)) && !events && !nwmb && !ndma);
	assert(c1.tc_replace == c0.tc_replace &&
	       c1.tc_destroy == c0.tc_destroy && c1.reset == c0.reset &&
	       c1.policy == c0.policy);

	setup(2);
	ppe56_lab_armed = 1;
	{
		u32 token = nf_ingress_diag_batch_begin();

		assert(in.policy_epoch && token);
		assert(!nf_ingress_diag_epoch());
		assert(ppe53_engine_run(&eth, &in, resolve) == -ESTALE);
		assert(nf_ingress_diag_batch_end(token));
	}
	assert(nf_ingress_diag_epoch() != in.policy_epoch);
	assert(ppe53_engine_run(&eth, &in, resolve) == -ESTALE);
	assert(!ppe53_owner && !calls && !events && !ndma && !nwmb);
	ppe56_lab_armed = 0;
	puts("PASS pending and completed batch reject old probe before resolution");

	/* Conflicting TC mutations synchronously revoke the published owner. */
	sync_check(SYNC_REPLACE_CONFLICT, false, -EADDRINUSE, "tc_conflict",
		   1, 0, 0, 0);
	sync_check(SYNC_DESTROY_CONFLICT, false, -EADDRINUSE, "tc_conflict",
		   0, 1, 0, 0);
	sync_check(SYNC_DESTROY_STORED, false, -EADDRINUSE, "tc_conflict",
		   0, 1, 0, 0);
	sync_check(SYNC_REPLACE_L2, false, -EADDRINUSE, "tc_conflict",
		   1, 0, 0, 0);
	/* Unrelated TC mutations must leave the owner and counters untouched. */
	sync_check(SYNC_REPLACE_NONCONF, false, 0, NULL, 0, 0, 0, 0);
	sync_check(SYNC_DESTROY_NONCONF, false, 0, NULL, 0, 0, 0, 0);
	/* Unpublished owner is fail-closed, with no hardware write. */
	sync_check(SYNC_PREPARE_TC, true, -EADDRINUSE, "tc_conflict",
		   1, 0, 0, 0);

	/* Reset paths synchronously revoke the owner under the same lock. */
	sync_check(SYNC_PREPARE_RESET, true, -ESHUTDOWN, "cancel", 0, 0, 1, 0);
	sync_check(SYNC_RESET, false, -ESHUTDOWN, "cancel", 0, 0, 1, 0);
	sync_check(SYNC_RESET_DISABLE, false, -ESHUTDOWN, "cancel", 0, 0, 1, 0);
	/* Reset scoped to another eth must not revoke this owner. */
	sync_check(SYNC_RESET_OTHER, false, 0, NULL, 0, 0, 0, 0);
	sync_check(SYNC_POLICY, false, -ESTALE, "policy_change", 0, 0, 0, 1);
	sync_check(SYNC_POLICY, true, -ESTALE, "policy_change", 0, 0, 0, 1);
	sync_check(SYNC_POLICY_NESTED, false, -ESTALE, "policy_change",
		   0, 0, 0, 1);
	sync_check(SYNC_POLICY_NESTED, true, -ESTALE, "policy_change",
		   0, 0, 0, 1);
	puts("PASS policy revoke advances events, counts once, nested fence+batch, no deadlock");

	puts("PASS TC<->real owner fault injection: replace/destroy/L2/prepare/reset revoke, reason counters, whole-TC-mutex check");
}
