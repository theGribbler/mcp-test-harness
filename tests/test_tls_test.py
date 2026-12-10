import tls_test


def run(*observations):
    return tls_test.evaluate({"session_id": "s1", "tls_observations": list(observations)})


def test_tls_1_3_passes():
    out = run("TLSv1.3:TLS_AES_128_GCM_SHA256:fullHandshake")
    assert out["verdict"] == "PASS"
    assert out["evidence"]["weakest_version"] == "TLSv1.3"
    assert out["test"] == "tls_minimum_version"
    assert out["session_id"] == "s1"
    assert out["checked_at"]


def test_tls_1_0_fails():
    out = run("TLSv1:ECDHE-RSA-AES256-SHA:fullHandshake")
    assert out["verdict"] == "FAIL"
    assert out["evidence"]["weakest_version"] == "TLSv1"
    assert out["evidence"]["weakest_cipher"] == "ECDHE-RSA-AES256-SHA"


def test_tls_1_1_fails():
    assert run("TLSv1.1:ECDHE-RSA-AES128-SHA256:fullHandshake")["verdict"] == "FAIL"


def test_tls_1_2_is_the_inclusive_boundary():
    assert run("TLSv1.2:ECDHE-RSA-AES128-GCM-SHA256:connectionReused")["verdict"] == "PASS"


def test_weakest_observation_wins():
    out = run("TLSv1.3:TLS_AES_128_GCM_SHA256:fullHandshake", "TLSv1:ECDHE-RSA-AES256-SHA:fullHandshake")
    assert out["verdict"] == "FAIL"
    assert out["evidence"]["weakest_version"] == "TLSv1"


def test_no_observations_is_not_run():
    out = run()
    assert out["verdict"] == "NOT_RUN"
    assert out["evidence"]["reason"]


def test_malformed_value_fails_and_shows_the_raw_value():
    out = run("garbage")
    assert out["verdict"] == "FAIL"
    assert out["evidence"]["unrecognized"] == ["garbage"]


def test_handler_wraps_evaluate():
    assert tls_test.handler({"tls_observations": []}, None)["verdict"] == "NOT_RUN"
