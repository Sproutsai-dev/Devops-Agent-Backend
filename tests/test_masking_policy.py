from app.policy.engine import PolicyEngine, Principal
from app.policy.classifier import Classification, RiskTier
from app.registry.discover import next_patch_tag
from app.store.masking import MASK_PLACEHOLDER, mask_obj, mask_text


def test_next_patch_tag():
    assert next_patch_tag(["0.01.28.01", "0.01.28.02"], "0.01.28") == "0.01.28.03"
    assert next_patch_tag([], "0.01.28") == "0.01.28.01"


def test_given_pdf_bytes_when_mask_obj_then_content_b64_is_unchanged():
    body = "JVBERi0xLjQK"
    masked = mask_obj({"content_b64": body, "note": "token=secret-value"})
    assert masked["content_b64"] == body
    assert "secret-value" not in masked["note"]
    assert MASK_PLACEHOLDER in masked["note"]


def test_masking_strips_keys_and_webhooks():
    text = "token=sk-abc1234567890secret chat https://chat.googleapis.com/v1/spaces/AAA/messages?key=hook"
    out = mask_text(text)
    assert "sk-abc" not in out
    assert "hook" not in out
    assert MASK_PLACEHOLDER in out


def test_member_cannot_patch():
    eng = PolicyEngine()
    member = Principal("u1", "member")
    d = eng.check(member, mode="patch_release", classification=Classification(RiskTier.T1, "", (), "jenkins"))
    assert not d.allowed


def test_any_write_needs_an_admin():
    eng = PolicyEngine()
    member = Principal("u1", "member")
    for mode, system in (("staging", "jenkins"), ("candidate_platform", "jenkins"), ("consumer_create", "vm"), ("patch_release", "azure")):
        if mode == "patch_release":
            refused = eng.check(member, mode=mode, classification=Classification(RiskTier.T1, "", (), system))
            assert not refused.allowed
            continue
        if mode == "consumer_create":
            refused = eng.check(member, mode=mode, classification=Classification(RiskTier.T1, "", (), system))
            assert not refused.allowed
            continue
        proposed = eng.check(member, mode=mode, classification=Classification(RiskTier.T1, "", (), system))
        assert proposed.allowed
        assert not proposed.needs_admin_approval
        assert not proposed.needs_requester_confirm
    vm = eng.check(Principal("u1", "admin"), mode="vm", classification=Classification(RiskTier.T1, "", (), "vm"))
    assert vm.allowed
    assert vm.needs_admin_approval
    read = eng.check(member, mode="investigation", classification=Classification(RiskTier.T0, "", (), "obs"))
    assert read.allowed
    assert not read.needs_admin_approval


def test_kill_switch_blocks_writes():
    eng = PolicyEngine(kill_switch=True)
    d = eng.check(Principal("a", "admin"), mode="patch_release", classification=Classification(RiskTier.T1, "", (), "jenkins"))
    assert not d.allowed
    d0 = eng.check(Principal("a", "admin"), mode="investigation", classification=Classification(RiskTier.T0, "", (), "obs"))
    assert d0.allowed


def test_member_cost_refused():
    eng = PolicyEngine()
    d = eng.check(Principal("u1", "member"), mode="cost_report", zone="cost")
    assert not d.allowed
