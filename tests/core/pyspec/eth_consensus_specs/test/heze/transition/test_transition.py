from eth_consensus_specs.test.context import (
    expect_assertion_error,
    ForkMeta,
    get_copy_of_spec,
    spec_with_config_overrides,
    with_fork_metas,
    with_presets,
)
from eth_consensus_specs.test.helpers.attestations import next_epoch_with_attestations
from eth_consensus_specs.test.helpers.block import (
    build_empty_block,
    build_empty_block_for_next_slot,
    sign_block,
)
from eth_consensus_specs.test.helpers.builder_deposit_requests import (
    prepare_process_builder_deposit_request,
)
from eth_consensus_specs.test.helpers.consolidations import prepare_switch_to_compounding_request
from eth_consensus_specs.test.helpers.constants import GLOAS, HEZE, MINIMAL
from eth_consensus_specs.test.helpers.deposits import (
    make_withdrawal_credentials,
    prepare_deposit_request,
)
from eth_consensus_specs.test.helpers.fork_transition import state_transition_across_slots
from eth_consensus_specs.test.helpers.gloas.bid import build_signed_bid
from eth_consensus_specs.test.helpers.keys import builder_privkeys
from eth_consensus_specs.test.helpers.state import (
    state_transition_and_sign_block,
    transition_to,
)
from eth_consensus_specs.test.helpers.withdrawals import (
    prepare_withdrawal_request,
    set_compounding_withdrawal_credential,
)
from eth_consensus_specs.test.heze.block_processing.test_process_builder_pq_registration_request import (
    prepare_builder_pq_registration_request,
)
from eth_consensus_specs.test.heze.block_processing.test_process_validator_pq_registration_request import (
    prepare_validator_pq_registration_request,
)


def _transition_to_heze_after_full_payload(
    spec, post_spec, state, fork_epoch, pre_tag, commit_spec=None
):
    """
    Build blocks up to the last pre-fork slot, whose bid commits to a deposit
    request as the ``ExecutionRequests`` type of ``commit_spec``, by default the
    pre-fork spec, then upgrade the state at the fork slot. Return the pre-fork
    blocks, the post-fork state, and the pre-fork execution requests.
    """
    if commit_spec is None:
        commit_spec = spec

    last_pre_fork_slot = spec.Uint64(fork_epoch) * spec.SLOTS_PER_EPOCH - 1
    blocks = [
        pre_tag(block)
        for block in state_transition_across_slots(spec, state, last_pre_fork_slot - 1)
    ]

    requests = spec.ExecutionRequests(
        deposits=spec.DepositRequests.of(
            prepare_deposit_request(
                spec, len(state.validators), spec.MIN_ACTIVATION_BALANCE, signed=True
            )
        ),
    )
    block = build_empty_block_for_next_slot(spec, state)
    bid = block.body.signed_execution_payload_bid.message
    bid.execution_requests_root = commit_spec.hash_tree_root(
        commit_spec.ExecutionRequests(deposits=requests.deposits)
    )
    bid.block_hash = spec.Hash32(b"\x42" * 32)
    blocks.append(pre_tag(state_transition_and_sign_block(spec, state, block)))
    assert state.slot == last_pre_fork_slot

    spec.process_slots(state, state.slot + 1)
    state = post_spec.upgrade_to_heze(state)

    return blocks, state, requests


def _build_block_on_full_parent(post_spec, state, requests, slot=None):
    block = build_empty_block(post_spec, state, slot=state.slot if slot is None else slot)
    block.body.signed_execution_payload_bid.message.parent_block_hash = (
        state.latest_execution_payload_bid.block_hash
    )
    block.body.parent_execution_requests = requests
    return block


def _get_spec_accepting_pre_fork_pq_registrations(spec, post_spec):
    """
    Return a copy of ``post_spec`` that applies PQ registration requests given
    for a full pre-fork parent instead of rejecting them.
    """
    lenient_spec = get_copy_of_spec(post_spec)

    def process_parent_execution_payload(state, block):
        requests = block.body.parent_execution_requests
        pre_fork_requests = spec.ExecutionRequests(
            deposits=requests.deposits,
            withdrawals=requests.withdrawals,
            consolidations=requests.consolidations,
            builder_deposits=requests.builder_deposits,
            builder_exits=requests.builder_exits,
        )
        assert (
            spec.hash_tree_root(pre_fork_requests)
            == state.latest_execution_payload_bid.execution_requests_root
        )
        lenient_spec.apply_parent_execution_payload(state, requests)

    lenient_spec.process_parent_execution_payload = process_parent_execution_payload
    return lenient_spec


def _run_invalid_block_on_full_parent(lenient_spec, post_spec, state, block):
    """
    Give ``block`` the state root that ``lenient_spec`` computes for it, so that
    ``post_spec`` can only reject it for the check that ``lenient_spec`` lacks.
    Return the signed block and the lenient post-state.
    """
    lenient_state = state.copy()
    lenient_spec.process_block(lenient_state, block)
    block.state_root = lenient_state.hash_tree_root()
    signed_block = sign_block(post_spec, state, block)

    expect_assertion_error(lambda: post_spec.process_block(state, block))
    return signed_block, lenient_state


@with_fork_metas([ForkMeta(pre_fork_name=GLOAS, post_fork_name=HEZE, fork_epoch=2)])
def test_transition_full_last_pre_fork_payload(
    state, fork_epoch, spec, post_spec, pre_tag, post_tag
):
    """
    Test that the first Heze block can build on the full payload of the last
    Gloas block, whose bid commits to the Gloas ``ExecutionRequests`` type.
    """
    post_spec, _ = spec_with_config_overrides(
        get_copy_of_spec(post_spec), {"HEZE_FORK_EPOCH": fork_epoch}
    )
    yield "pre", state

    blocks, state, pre_fork_requests = _transition_to_heze_after_full_payload(
        spec, post_spec, state, fork_epoch, pre_tag
    )
    requests = post_spec.ExecutionRequests(deposits=pre_fork_requests.deposits)
    assert (
        post_spec.hash_tree_root(requests)
        != state.latest_execution_payload_bid.execution_requests_root
    )

    block = _build_block_on_full_parent(post_spec, state, requests)
    pre_pending_deposits_len = len(state.pending_deposits)
    post_spec.process_block(state, block)
    block.state_root = state.hash_tree_root()
    blocks.append(post_tag(sign_block(post_spec, state, block)))

    assert state.latest_block_hash == post_spec.Hash32(b"\x42" * 32)
    assert len(state.pending_deposits) == pre_pending_deposits_len + 1

    yield "blocks", blocks
    yield "post", state


@with_fork_metas([ForkMeta(pre_fork_name=GLOAS, post_fork_name=HEZE, fork_epoch=2)])
def test_transition_full_last_pre_fork_payload_with_pq_registration(
    state, fork_epoch, spec, post_spec, pre_tag, post_tag
):
    """
    Test that the first Heze block cannot add a validator PQ registration
    request to the requests of a full pre-fork parent, since its bid does not
    commit to it. The block's state root assumes the request is applied, so the
    check on the PQ registration requests is the only reason to reject it.
    """
    post_spec, _ = spec_with_config_overrides(
        get_copy_of_spec(post_spec), {"HEZE_FORK_EPOCH": fork_epoch}
    )
    set_compounding_withdrawal_credential(spec, state, 0)
    yield "pre", state

    blocks, state, pre_fork_requests = _transition_to_heze_after_full_payload(
        spec, post_spec, state, fork_epoch, pre_tag
    )
    requests = post_spec.ExecutionRequests(
        deposits=pre_fork_requests.deposits,
        validator_pq_registrations=post_spec.ValidatorPQRegistrationRequests.of(
            prepare_validator_pq_registration_request(post_spec, state, 0, b"\x33" * 80)
        ),
    )

    block = _build_block_on_full_parent(post_spec, state, requests)
    lenient_spec = _get_spec_accepting_pre_fork_pq_registrations(spec, post_spec)
    signed_block, lenient_state = _run_invalid_block_on_full_parent(
        lenient_spec, post_spec, state, block
    )
    assert [
        registration.validator_index for registration in lenient_state.validator_pq_registrations
    ] == [0]
    blocks.append(post_tag(signed_block))

    yield "blocks", blocks
    yield "post", None


@with_fork_metas([ForkMeta(pre_fork_name=GLOAS, post_fork_name=HEZE, fork_epoch=2)])
def test_transition_full_last_pre_fork_payload_with_builder_pq_registration(
    state, fork_epoch, spec, post_spec, pre_tag, post_tag
):
    """
    Test that the first Heze block cannot add a builder PQ registration
    request to the requests of a full pre-fork parent, since its bid does not
    commit to it. The block's state root assumes the request is applied, so the
    check on the PQ registration requests is the only reason to reject it.
    """
    post_spec, _ = spec_with_config_overrides(
        get_copy_of_spec(post_spec), {"HEZE_FORK_EPOCH": fork_epoch}
    )
    yield "pre", state

    blocks, state, pre_fork_requests = _transition_to_heze_after_full_payload(
        spec, post_spec, state, fork_epoch, pre_tag
    )
    requests = post_spec.ExecutionRequests(
        deposits=pre_fork_requests.deposits,
        builder_pq_registrations=post_spec.BuilderPQRegistrationRequests.of(
            prepare_builder_pq_registration_request(post_spec, state, 0, b"\x33" * 40)
        ),
    )

    block = _build_block_on_full_parent(post_spec, state, requests)
    lenient_spec = _get_spec_accepting_pre_fork_pq_registrations(spec, post_spec)
    signed_block, lenient_state = _run_invalid_block_on_full_parent(
        lenient_spec, post_spec, state, block
    )
    assert [
        registration.builder_pubkey for registration in lenient_state.builder_pq_registrations
    ] == [state.builders[0].pubkey]
    blocks.append(post_tag(signed_block))

    yield "blocks", blocks
    yield "post", None


@with_fork_metas([ForkMeta(pre_fork_name=GLOAS, post_fork_name=HEZE, fork_epoch=2)])
def test_transition_full_last_pre_fork_payload_heze_root_commitment(
    state, fork_epoch, spec, post_spec, pre_tag, post_tag
):
    """
    Test that the first Heze block cannot build on the full payload of the
    last Gloas block if that block's bid commits to the Heze rather than the
    Gloas ``ExecutionRequests`` type. The block's state root assumes the Heze
    type is accepted, so the commitment check is the only reason to reject it.
    """
    post_spec, _ = spec_with_config_overrides(
        get_copy_of_spec(post_spec), {"HEZE_FORK_EPOCH": fork_epoch}
    )
    yield "pre", state

    blocks, state, pre_fork_requests = _transition_to_heze_after_full_payload(
        spec, post_spec, state, fork_epoch, pre_tag, commit_spec=post_spec
    )
    requests = post_spec.ExecutionRequests(deposits=pre_fork_requests.deposits)
    assert (
        post_spec.hash_tree_root(requests)
        == state.latest_execution_payload_bid.execution_requests_root
    )

    block = _build_block_on_full_parent(post_spec, state, requests)
    # Treating the parent as post-fork verifies the requests against the Heze type
    lenient_spec, _ = spec_with_config_overrides(
        get_copy_of_spec(post_spec), {"HEZE_FORK_EPOCH": 0}
    )
    signed_block, lenient_state = _run_invalid_block_on_full_parent(
        lenient_spec, post_spec, state, block
    )
    assert lenient_state.latest_block_hash == post_spec.Hash32(b"\x42" * 32)
    blocks.append(post_tag(signed_block))

    yield "blocks", blocks
    yield "post", None


@with_fork_metas([ForkMeta(pre_fork_name=GLOAS, post_fork_name=HEZE, fork_epoch=66)])
@with_presets([MINIMAL], reason="too slow")
def test_transition_full_pre_fork_parent_after_skipped_epoch(
    state, fork_epoch, spec, post_spec, pre_tag, post_tag
):
    """
    Test that the first Heze block, proposed in the epoch after the fork epoch,
    can build on the full payload of the last Gloas block, whose bid commits to
    the Gloas ``ExecutionRequests`` type and pays the builder. The requests are
    verified against the Gloas type and applied. Since the payment entry of the
    parent has been evicted, its payment is appended to the builder pending
    withdrawals and swept by the same block.
    """
    post_spec, _ = spec_with_config_overrides(
        get_copy_of_spec(post_spec), {"HEZE_FORK_EPOCH": fork_epoch}
    )
    bidder_index = spec.BuilderIndex(0)
    exiting_builder_index = spec.BuilderIndex(1)
    exiting_validator_index = spec.ValidatorIndex(1)
    switching_validator_index = spec.ValidatorIndex(2)
    deposit_validator_index = len(state.validators)
    new_builder_index = len(state.builders)
    bid_value = spec.Gwei(10**8)
    block_hash = spec.Hash32(b"\x42" * 32)

    requests = spec.ExecutionRequests(
        deposits=spec.DepositRequests.of(
            prepare_deposit_request(
                spec,
                deposit_validator_index,
                spec.MIN_ACTIVATION_BALANCE,
                withdrawal_credentials=make_withdrawal_credentials(
                    spec, spec.ETH1_ADDRESS_WITHDRAWAL_PREFIX, b"\x78"
                ),
                signed=True,
            )
        ),
        withdrawals=spec.WithdrawalRequests.of(
            prepare_withdrawal_request(spec, state, exiting_validator_index)
        ),
        consolidations=spec.ConsolidationRequests.of(
            prepare_switch_to_compounding_request(spec, state, switching_validator_index)
        ),
        builder_deposits=spec.BuilderDepositRequests.of(
            prepare_process_builder_deposit_request(spec, state, signed=True)
        ),
        builder_exits=spec.BuilderExitRequests.of(
            spec.BuilderExitRequest(
                source_address=state.builders[exiting_builder_index].execution_address,
                pubkey=state.builders[exiting_builder_index].pubkey,
            )
        ),
    )

    # Finalize past the deposit epoch of the builders so that they are active
    for _ in range(4):
        _, _, state = next_epoch_with_attestations(
            spec, state, fill_cur_epoch=True, fill_prev_epoch=True
        )
    assert state.finalized_checkpoint.epoch > state.builders[bidder_index].deposit_epoch

    last_pre_fork_slot = spec.Uint64(fork_epoch) * spec.SLOTS_PER_EPOCH - 1
    transition_to(spec, state, last_pre_fork_slot - 1)
    yield "pre", state

    # The last Gloas block carries a builder bid that commits to the requests
    block = build_empty_block_for_next_slot(spec, state)
    signed_bid = build_signed_bid(
        spec,
        state,
        bidder_index,
        slot=block.slot,
        parent_block_hash=state.latest_block_hash,
        parent_block_root=block.parent_root,
        value=bid_value,
        block_hash=block_hash,
        valid_signature=False,
    )
    signed_bid.message.execution_requests_root = spec.hash_tree_root(requests)
    domain = spec.get_domain(state, spec.DOMAIN_BEACON_BUILDER)
    signed_bid.signature = spec.bls.Sign(
        builder_privkeys[bidder_index], spec.compute_signing_root(signed_bid.message, domain)
    )
    block.body.signed_execution_payload_bid = signed_bid
    blocks = [pre_tag(state_transition_and_sign_block(spec, state, block))]
    parent_bid = state.latest_execution_payload_bid

    spec.process_slots(state, state.slot + 1)
    state = post_spec.upgrade_to_heze(state)

    # The first Heze block is in the epoch after the fork epoch, so its parent
    # is older than the previous epoch and its payment entry has been evicted
    first_slot = post_spec.Uint64(fork_epoch + 1) * post_spec.SLOTS_PER_EPOCH
    heze_requests = post_spec.ExecutionRequests(
        deposits=requests.deposits,
        withdrawals=requests.withdrawals,
        consolidations=requests.consolidations,
        builder_deposits=requests.builder_deposits,
        builder_exits=requests.builder_exits,
    )
    assert (
        post_spec.hash_tree_root(heze_requests)
        != state.latest_execution_payload_bid.execution_requests_root
    )
    evicted_state = state.copy()
    post_spec.process_slots(evicted_state, first_slot)
    assert post_spec.get_pending_balance_to_withdraw_for_builder(evicted_state, bidder_index) == 0

    block = _build_block_on_full_parent(post_spec, state, heze_requests, slot=first_slot)
    pre_bidder_balance = state.builders[bidder_index].balance
    pre_pending_deposits_len = len(state.pending_deposits)
    blocks.append(post_tag(state_transition_and_sign_block(post_spec, state, block)))

    assert state.latest_block_hash == block_hash
    assert state.execution_payload_availability[
        last_pre_fork_slot % post_spec.SLOTS_PER_HISTORICAL_ROOT
    ]
    # The payment is appended to the builder pending withdrawals and swept
    assert state.builders[bidder_index].balance == pre_bidder_balance - bid_value
    bidder_validator_index = post_spec.convert_builder_index_to_validator_index(bidder_index)
    assert [
        (withdrawal.address, withdrawal.amount)
        for withdrawal in state.payload_expected_withdrawals
        if withdrawal.validator_index == bidder_validator_index
    ] == [(parent_bid.fee_recipient, bid_value)]
    assert len(state.builder_pending_withdrawals) == 0
    # The requests are applied
    assert len(state.pending_deposits) == pre_pending_deposits_len + 1
    assert state.pending_deposits[-1].pubkey == requests.deposits[0].pubkey
    assert state.validators[exiting_validator_index].exit_epoch != post_spec.FAR_FUTURE_EPOCH
    assert post_spec.has_compounding_withdrawal_credential(
        state.validators[switching_validator_index]
    )
    assert state.builders[new_builder_index].pubkey == requests.builder_deposits[0].pubkey
    assert state.builders[exiting_builder_index].withdrawable_epoch != post_spec.FAR_FUTURE_EPOCH

    yield "blocks", blocks
    yield "post", state
