from datetime import datetime, timedelta, timezone
import pytest
from sia.playground.controller import Decision, PlaygroundController, PlaygroundError, VerificationBinding, resolve_provider_outcome

def payload():
    return {"what":"Add governed operation","why":"Test owner control","who":"AppelJr","when":"after review","where":"local Playground","how":"isolated branch","risk":"unauthorized execution","reward":"auditable workflow","pros":["reversible"],"cons":["implementation cost"]}

def verifier(challenge):
    now=datetime.now(timezone.utc)
    return VerificationBinding(True,challenge["owner_id"],"device:test",challenge["request_digest"],challenge["decision"],challenge["policy_version"],challenge["scope"],now.isoformat(),(now+timedelta(minutes=5)).isoformat(),"test-only-fixture")

def test_json_decision_without_trusted_verifier_is_not_authority(tmp_path):
    c=PlaygroundController(tmp_path/"db.sqlite",owner_id="AppelJr",policy_version="p1")
    c.submit("r1",payload())
    with pytest.raises(PlaygroundError,match="OWNER_VERIFIER_UNAVAILABLE"): c.decide("r1",Decision.ACCEPT,{"accepted":True})
    assert c.snapshot("r1")["status"]=="PROPOSED"

def test_separate_decision_pretest_execution_and_promotion_gates(tmp_path):
    c=PlaygroundController(tmp_path/"db.sqlite",owner_id="AppelJr",policy_version="p1",verifier=verifier)
    c.submit("r1",payload()); c.decide("r1","ACCEPT",{})
    with pytest.raises(PlaygroundError,match="PRETEST_GATE_NOT_PASS"): c.authorize_execution("r1",{})
    c.record_pretest("r1",result="PASS",receipt={"tests":4,"status":"PASS"})
    c.authorize_execution("r1",{}); c.record_execution("r1",receipt={"run_id":"local-1"},success=True)
    c.authorize_promotion("r1",{})
    assert c.snapshot("r1")["promotion_status"]=="PROMOTION_AUTHORIZED"
    assert c.verify_evidence()["valid"]

def test_scope_binding_mismatch_fails_closed(tmp_path):
    def bad(ch):
        now=datetime.now(timezone.utc)
        return VerificationBinding(True,ch["owner_id"],"device",ch["request_digest"],ch["decision"],ch["policy_version"],"wrong",now.isoformat(),(now+timedelta(minutes=5)).isoformat(),"bad")
    c=PlaygroundController(tmp_path/"db.sqlite",owner_id="AppelJr",policy_version="p1",verifier=bad); c.submit("r1",payload())
    with pytest.raises(PlaygroundError,match="OWNER_PROOF_BINDING_INVALID"): c.decide("r1","ACCEPT",{})

def test_provider_outcomes_never_authorize():
    assert resolve_provider_outcome("PASS")["allowed"] is False
    assert resolve_provider_outcome("YANK")["status"]=="QUARANTINED"
    assert resolve_provider_outcome("REWRITE")["status"]=="REWORK_REQUIRED"
    assert resolve_provider_outcome("JUDGE_DEAD")["status"]=="EMERGENCY_STATIC_POLICY_ONLY"
    assert resolve_provider_outcome("PASS",grok_available=False)["allowed"] is False

def test_evidence_tampering_detected(tmp_path):
    c=PlaygroundController(tmp_path/"db.sqlite",owner_id="AppelJr",policy_version="p1"); c.submit("r1",payload())
    with c._db() as db:
        db.execute("DROP TRIGGER evidence_no_update")
        db.execute("UPDATE evidence SET payload='{}' WHERE sequence=1")
    assert c.verify_evidence()["valid"] is False

def test_three_failed_pretests_force_discuss(tmp_path):
    c=PlaygroundController(tmp_path/"db.sqlite",owner_id="AppelJr",policy_version="p1",verifier=verifier)
    c.submit("r1",payload()); c.decide("r1","ACCEPT",{})
    for attempt in range(1,4):
        result=c.record_pretest("r1",result="FAIL",receipt={"attempt":attempt})
        assert result["attempts"]==attempt
    assert c.snapshot("r1")["status"]=="DISCUSS"
    with pytest.raises(PlaygroundError,match="PROPOSAL_NOT_ACCEPTED"):
        c.record_pretest("r1",result="PASS",receipt={"attempt":4})
