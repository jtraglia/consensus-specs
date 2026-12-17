from eth_consensus_specs.test.context import spec_state_test, with_heze_and_later
from eth_consensus_specs.test.helpers.block import (
    build_empty_block,
    build_empty_block_for_next_slot,
)
from eth_consensus_specs.test.helpers.execution_payload import (
    build_signed_execution_payload_envelope,
    commit_bid_to_execution_payload,
)
from eth_consensus_specs.test.helpers.fork_choice import (
    add_execution_payload,
    get_genesis_forkchoice_store_and_block,
    tick_and_add_block,
)
from eth_consensus_specs.test.helpers.state import state_transition_and_sign_block
from eth_consensus_specs.test.helpers.withdrawals import set_compounding_withdrawal_credential
from eth_consensus_specs.test.heze.block_processing.test_process_builder_pq_registration_request import (
    prepare_builder_pq_registration_request,
)
from eth_consensus_specs.test.heze.block_processing.test_process_validator_pq_registration_request import (
    get_validator_pq_registrations,
    prepare_validator_pq_registration_request,
)


def get_builder_pq_registrations(state):
    return [
        (registration.builder_pubkey, registration.pq_data, registration.slot)
        for registration in state.builder_pq_registrations
    ]


@with_heze_and_later
@spec_state_test
def test_on_block__full_and_empty_children_of_pq_registration_payload(spec, state):
    """
    Test that the PQ registration requests of a delivered payload are applied
    only by the child that builds on the full parent, and not by a sibling that
    builds on the empty parent and is processed after it.
    """
    validator_index = 0
    builder_index = 0
    set_compounding_withdrawal_credential(spec, state, validator_index)
    requests = spec.ExecutionRequests(
        validator_pq_registrations=spec.ValidatorPQRegistrationRequests.of(
            prepare_validator_pq_registration_request(spec, state, validator_index, b"\x33" * 80)
        ),
        builder_pq_registrations=spec.BuilderPQRegistrationRequests.of(
            prepare_builder_pq_registration_request(spec, state, builder_index, b"\x44" * 40)
        ),
    )

    store, anchor_block = get_genesis_forkchoice_store_and_block(spec, state)
    yield "anchor_state", state
    yield "anchor_block", anchor_block

    test_steps = []

    # Block A commits to a payload that carries the PQ registration requests
    block_a = build_empty_block_for_next_slot(spec, state)
    block_a.body.signed_execution_payload_bid.message.execution_requests_root = spec.hash_tree_root(
        requests
    )
    commit_bid_to_execution_payload(spec, state, block_a, requests)
    signed_block_a = state_transition_and_sign_block(spec, state, block_a)
    block_a_root = signed_block_a.message.hash_tree_root()
    yield from tick_and_add_block(spec, store, signed_block_a, test_steps)

    envelope_a = build_signed_execution_payload_envelope(
        spec, state, block_a_root, signed_block_a, execution_requests=requests
    )
    yield from add_execution_payload(spec, store, envelope_a, test_steps)

    # Block C_full builds on the full parent and applies the requests
    full_state = store.block_states[block_a_root].copy()
    block_c_full = build_empty_block_for_next_slot(spec, full_state)
    block_c_full.body.signed_execution_payload_bid.message.parent_block_hash = (
        signed_block_a.message.body.signed_execution_payload_bid.message.block_hash
    )
    block_c_full.body.parent_execution_requests = requests
    signed_block_c_full = state_transition_and_sign_block(spec, full_state, block_c_full)
    block_c_full_root = signed_block_c_full.message.hash_tree_root()
    yield from tick_and_add_block(spec, store, signed_block_c_full, test_steps)
    assert spec.get_parent_payload_status(store, block_c_full) == spec.PAYLOAD_STATUS_FULL
    assert spec.get_head(store).root == block_c_full_root

    # Block C_empty builds on the empty parent in the next slot
    empty_state = store.block_states[block_a_root].copy()
    block_c_empty = build_empty_block(spec, empty_state, slot=block_c_full.slot + 1)
    signed_block_c_empty = state_transition_and_sign_block(spec, empty_state, block_c_empty)
    block_c_empty_root = signed_block_c_empty.message.hash_tree_root()
    yield from tick_and_add_block(spec, store, signed_block_c_empty, test_steps)
    assert spec.get_parent_payload_status(store, block_c_empty) == spec.PAYLOAD_STATUS_EMPTY
    assert spec.get_head(store).root == block_c_empty_root

    # Block D builds on C_full after C_empty has been processed
    d_state = store.block_states[block_c_full_root].copy()
    block_d = build_empty_block(spec, d_state, slot=block_c_empty.slot + 1)
    signed_block_d = state_transition_and_sign_block(spec, d_state, block_d)
    block_d_root = signed_block_d.message.hash_tree_root()
    yield from tick_and_add_block(spec, store, signed_block_d, test_steps)
    assert spec.get_head(store).root == block_d_root

    yield "steps", test_steps

    expected_validator_registrations = [(validator_index, validator_index, b"\x33" * 80, 32)]
    expected_builder_registrations = [
        (state.builders[builder_index].pubkey, b"\x44" * 40, block_c_full.slot)
    ]
    for root in (block_a_root, block_c_empty_root):
        assert get_validator_pq_registrations(store.block_states[root]) == []
        assert get_builder_pq_registrations(store.block_states[root]) == []
    for root in (block_c_full_root, block_d_root):
        block_state = store.block_states[root]
        assert get_validator_pq_registrations(block_state) == expected_validator_registrations
        assert block_state.validator_pq_registrations[0].slot == block_c_full.slot
        assert get_builder_pq_registrations(block_state) == expected_builder_registrations
