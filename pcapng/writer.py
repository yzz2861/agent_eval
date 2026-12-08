import pcapng.blocks as blocks
from pcapng.exceptions import PcapngDumpError


class FileWriter(object):
    """
    pcap-ng file writer.
    """

    __slots__ = [
        "stream",
        "interfaces",
        "current_section",
        "auto_interfaces",
    ]

    def __init__(self, stream, shb, auto_interfaces=True):
        """
        Start writing a new pcap-ng section to the given stream. Writes the
        :py:class:`SectionHeader` immediately. Also writes any
        :py:class:`InterfaceDescription` blocks that have been created for
        the section.

        :param stream:
            a file-like object to which to write the data.

        :param shb:
            a :py:class:`pcapng.blocks.SectionHeader` to start the section.
        """
        self.stream = stream
        self.interfaces = set()
        self.auto_interfaces = auto_interfaces
        if not isinstance(shb, blocks.SectionHeader):
            raise TypeError("not a SectionHeader")
        self.current_section = shb
        shb._write(self.stream)
        if auto_interfaces:
            for iface in sorted(shb.interfaces.keys()):
                self.interfaces.add(iface)
                shb.interfaces[iface]._write(stream)

    def write_block(self, blk):
        """
        Write the given block to this stream.

        If the block is a :py:class:`pcapng.blocks.SectionHeader`, then a new
        section will be started in the same output stream, along with any
        :py:class:`InterfaceDescription` blocks that have been created for the section.

        :param blk:
            a :py:class:`pcapng.blocks.Block` to write.
        """
        if not isinstance(blk, blocks.Block):
            raise TypeError("not a pcapng block")

        if type(blk) is blocks.SectionHeader:
            # Starting a new section, so re-initialize
            self.__init__(self.stream, blk, self.auto_interfaces)
            return

        if type(blk) is blocks.UnknownBlock:
            if not blk.complete:
                raise PcapngDumpError(
                    "cannot write incomplete block of type 0x{0:08X}: "
                    "missing {1}".format(
                        blk.block_type, ", ".join(blk.missing_items)
                    )
                )
            if blk.section is None or blk.section is not self.current_section:
                raise PcapngDumpError("block not from current section")
            blk._write(self.stream)
            return

        if type(blk) is blocks.InterfaceDescription:
            if blk.section is not self.current_section:
                raise PcapngDumpError("block not from current section")
            # Have we already written this interface?
            if blk.interface_id in self.interfaces:
                # We have. Should this be an error?
                raise PcapngDumpError(
                    "duplicate interface_id {}".format(blk.interface_id)
                )
            # No, so add it
            self.interfaces.add(blk.interface_id)
        elif isinstance(blk, blocks.BlockWithInterfaceMixin):
            if blk.section is not self.current_section:
                raise PcapngDumpError("block not from current section")
            # Check that we've written the interface for this block
            if blk.interface.interface_id not in self.interfaces:
                raise PcapngDumpError("no matching interface written for block")
        elif blk.section is not None and blk.section is not self.current_section:
            raise PcapngDumpError("block not from current section")

        blk._write(self.stream)
