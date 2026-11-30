"""Tests unitaires pour le filtre BPF de PacketSniffer (P2-7 : pas de promisc, filtre restrictif)."""

import sys
from unittest.mock import MagicMock, patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from agent.sniffing import PacketSniffer, _BPF_FILTER


class TestSniffingBPF:
    """Le filtre BPF doit etre passe a scapy.sniff et le mode promisc desactive."""

    def test_bpf_filter_excludes_loopback(self):
        """Le filtre BPF doit exclure le trafic loopback (127.0.0.1)."""
        assert "not ip dst 127.0.0.1" in _BPF_FILTER
        assert "not ip src 127.0.0.1" in _BPF_FILTER

    def test_bpf_filter_excludes_broadcast(self):
        """Le filtre BPF doit exclure les trames broadcast."""
        assert "ether dst ff:ff:ff:ff:ff:ff" in _BPF_FILTER

    def test_sniff_called_with_filter_and_not_promisc(self):
        """scapy.sniff doit etre appele avec filter=_BPF_FILTER et sans promisc=True."""
        from queue import Queue

        q = Queue()
        sniffer = PacketSniffer(q, interface="eth0")

        with patch("agent.sniffing.sniff") as mock_sniff:
            sniffer.stop_event.set()
            sniffer.run()
            mock_sniff.assert_called_once()
            kwargs = mock_sniff.call_args.kwargs
            assert "filter" in kwargs, "Le filtre BPF doit etre passe a sniff()"
            assert kwargs["filter"] == _BPF_FILTER
            assert kwargs.get("promisc", False) is not True

    def test_sniff_store_zero(self):
        """store=0 pour ne pas accumuler les paquets en memoire."""
        from queue import Queue

        q = Queue()
        sniffer = PacketSniffer(q)

        with patch("agent.sniffing.sniff") as mock_sniff:
            sniffer.stop_event.set()
            sniffer.run()
            kwargs = mock_sniff.call_args.kwargs
            assert kwargs.get("store") == 0
