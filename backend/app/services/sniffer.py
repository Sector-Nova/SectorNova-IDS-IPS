"""Live capture is an explicit future integration; this starter does not sniff traffic."""


class PacketSniffer:
    def start(self) -> None:
        raise NotImplementedError(
            "Live capture is not enabled. Use authorized, platform-specific capture tooling."
        )
