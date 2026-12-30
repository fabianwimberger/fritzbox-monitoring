"""Unit tests for DOCSIS requests and channel processing."""

from unittest.mock import Mock

import pytest
from requests import Response

from exporter import FritzboxCollector


def _value(metric, **labels) -> float:
    return metric.labels(**labels)._value.get()


def _response(status: int, content_type: str, body: bytes) -> Response:
    response = Response()
    response.status_code = status
    response.headers["Content-Type"] = content_type
    response._content = body
    return response


class TestParseFrequency:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("36.000.000 Hz", 36_000_000),
            ("36,000,000", 36_000_000),
            ("36000000", 36_000_000),
            ("300 MHz", 300_000_000),
            ("1.2 GHz", 1_200_000_000),
            ("300 kHz", 300_000),
            ("36,5 MHz", 36_500_000),
            ("114.000", 114_000_000),
            ("31.600", 31_600_000),
            ("50,800", 50_800_000),
            ("1794.000", 1_794_000_000),
            ("602", 602_000_000),
            ("300 Hz", 300),
            ("not a frequency", None),
            ("", None),
            (None, None),
        ],
    )
    def test_formats(self, collector: FritzboxCollector, raw, expected) -> None:
        assert collector._parse_frequency(raw) == expected


class TestDataLuaSession:
    @pytest.mark.parametrize(
        ("status", "content_type", "body"),
        [
            (200, "text/html; charset=utf-8", b"<html>Login</html>"),
            (401, "text/plain", b"Unauthorized"),
            (403, "text/plain", b"Forbidden"),
            (200, "application/json", b'{"error": true}'),
        ],
    )
    def test_refresh_replays_request(
        self,
        collector: FritzboxCollector,
        monkeypatch: pytest.MonkeyPatch,
        status: int,
        content_type: str,
        body: bytes,
    ) -> None:
        post = Mock(
            side_effect=[
                _response(status, content_type, body),
                _response(200, "application/json", b'{"data": {}}'),
            ]
        )
        get_sid = Mock(return_value="fresh")
        monkeypatch.setattr(collector, "_cached_sid", "expired")
        monkeypatch.setattr(collector, "get_sid", get_sid)
        monkeypatch.setattr(collector._http_session, "post", post)

        assert collector._call_data_lua("expired", "docInfo", "channels") == {
            "data": {}
        }
        get_sid.assert_called_once_with(force_refresh=True)
        assert [request.kwargs["data"] for request in post.call_args_list] == [
            {"xhr": 1, "sid": "expired", "page": "docInfo", "xhrId": "channels"},
            {"xhr": 1, "sid": "fresh", "page": "docInfo", "xhrId": "channels"},
        ]

    @pytest.mark.parametrize(
        ("status", "renewed_sid", "expected_posts", "expected_cached_sid"),
        [(200, None, 1, None), (200, "fresh", 2, None), (503, None, 1, "expired")],
    )
    def test_unsuccessful_request(
        self,
        collector: FritzboxCollector,
        monkeypatch: pytest.MonkeyPatch,
        status: int,
        renewed_sid: str | None,
        expected_posts: int,
        expected_cached_sid: str | None,
    ) -> None:
        post = Mock(return_value=_response(status, "text/html", b"<html></html>"))

        def renew(**_kwargs: bool) -> str | None:
            if renewed_sid:
                collector._cached_sid = renewed_sid
            return renewed_sid

        get_sid = Mock(side_effect=renew)
        monkeypatch.setattr(collector, "_cached_sid", "expired")
        monkeypatch.setattr(collector, "get_sid", get_sid)
        monkeypatch.setattr(collector._http_session, "post", post)

        assert collector._call_data_lua("expired", "docInfo") is None
        assert post.call_count == expected_posts
        if status == 200:
            get_sid.assert_called_once_with(force_refresh=True)
        else:
            get_sid.assert_not_called()
        assert collector._cached_sid == expected_cached_sid


class TestLoginFailure:
    @pytest.mark.parametrize("sid", [None, "0000000000000000"])
    def test_sets_up_to_zero(
        self, collector: FritzboxCollector, monkeypatch, sid
    ) -> None:
        monkeypatch.setattr(collector, "get_sid", Mock(return_value=sid))
        collector.up.set(1)

        collector.collect_fritzbox_data_all()

        assert collector.up._value.get() == 0


class TestUpstreamChannel:
    def test_sets_power_frequency_modulation_and_multiplex(
        self, collector: FritzboxCollector
    ) -> None:
        collector._process_upstream_channel(
            {
                "channelID": "up-test-1",
                "powerLevel": "45.2",
                "frequency": "36.000.000 Hz",
                "type": "QAM256",
                "multiplex": "ATDMA",
            }
        )
        assert _value(collector.docsis_power_level_up, channel_id="up-test-1") == 45.2
        assert (
            _value(collector.docsis_frequency_up, channel_id="up-test-1") == 36_000_000
        )
        assert _value(collector.docsis_modulation_up, channel_id="up-test-1") == 256
        assert (
            _value(
                collector.docsis_multiplex_up,
                channel_id="up-test-1",
                multiplex="ATDMA",
            )
            == 1
        )


class TestDownstreamChannel:
    def test_sets_downstream_fields(self, collector: FritzboxCollector) -> None:
        collector._process_downstream_channel(
            {
                "channelID": "down-test-1",
                "powerLevel": "3.5",
                "frequency": "114.000.000 Hz",
                "modulation": "QAM256",
                "mse": "39.5",
                "latency": "0.5",
            }
        )
        assert (
            _value(collector.docsis_power_level_down, channel_id="down-test-1") == 3.5
        )
        assert (
            _value(collector.docsis_frequency_down, channel_id="down-test-1")
            == 114_000_000
        )
        assert _value(collector.docsis_modulation_down, channel_id="down-test-1") == 256
        assert _value(collector.docsis_snr_down, channel_id="down-test-1") == 39.5
        assert _value(collector.docsis_latency_down, channel_id="down-test-1") == 0.5

    def test_corrected_errors_track_deltas(self, collector: FritzboxCollector) -> None:
        cid = "down-errors-1"
        collector._process_downstream_channel({"channelID": cid, "corrErrors": 10})
        # The first sample only establishes a baseline.
        assert _value(collector.docsis_corr_errors, channel_id=cid) == 0
        collector._process_downstream_channel({"channelID": cid, "corrErrors": 25})
        assert _value(collector.docsis_corr_errors, channel_id=cid) == 15
        # A counter reset (modem reboot) must not yield a negative or huge delta.
        collector._process_downstream_channel({"channelID": cid, "corrErrors": 3})
        assert _value(collector.docsis_corr_errors, channel_id=cid) == 18

    def test_prune_removes_stale_channel_state(
        self, collector: FritzboxCollector
    ) -> None:
        cid = "down-prune-1"
        collector._process_downstream_channel(
            {"channelID": cid, "corrErrors": 5, "nonCorrErrors": 2}
        )
        assert cid in collector._previous_corr_errors
        assert cid in collector._previous_uncorr_errors
        collector._prune_downstream_channels(set())
        assert cid not in collector._previous_corr_errors
        assert cid not in collector._previous_uncorr_errors
