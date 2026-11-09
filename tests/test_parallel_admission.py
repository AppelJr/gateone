from unittest.mock import Mock

import pytest

from sia.parallel_admission import GenesisAdmissionAdapter


def test_adapter_requires_real_authority_instance():
    with pytest.raises(TypeError):
        GenesisAdmissionAdapter(object())


def test_invalid_digest_rejected_before_authority_call():
    authority = Mock()
    adapter = object.__new__(GenesisAdmissionAdapter)
    adapter._authority = authority
    with pytest.raises(ValueError, match="sha256"):
        adapter.admit(
            task_id="task-1",
            requester_id="human:test",
            capability=None,
            envelope_digest="not-a-digest",
        )
    authority.authorize_operation.assert_not_called()


def test_valid_envelope_delegates_decision_to_gateone():
    authority = Mock()
    expected = Mock(allowed=False)
    authority.make_operation_request.return_value = object()
    authority.authorize_operation.return_value = expected
    adapter = object.__new__(GenesisAdmissionAdapter)
    adapter._authority = authority
    result = adapter.admit(
        task_id="task-1",
        requester_id="human:test",
        capability=None,
        envelope_digest="sha256:" + "a" * 64,
    )
    assert result.decision is expected
    assert result.admitted is False
    authority.authorize_operation.assert_called_once()
