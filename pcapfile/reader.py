"""Compatibility reader facade with optional timestamp interpretation."""

from pcapfile.savefile import Reader, load_savefile, pcap_savefile

__all__ = ['Reader', 'load_savefile', 'pcap_savefile']
