"""Parse labeled IoT-23 connection logs."""

from dataclasses import dataclass
from decimal import Decimal
from ipaddress import IPv4Address


LABELS = {
    "benign": 0,
    "malicious": 1,
}


@dataclass(frozen=True)
class Connection:
    uid: str
    start_us: int
    duration_us: int | None
    src_ip: str
    src_port: str
    dst_ip: str
    dst_port: str
    protocol: str
    raw_label: str
    label: int | None
    detailed_label: str

    @property
    def end_us(self):
        if self.duration_us is None:
            return None

        return self.start_us + self.duration_us

    @property
    def supported(self):
        if self.protocol not in ("TCP", "UDP"):
            return False

        try:
            IPv4Address(self.src_ip)
            IPv4Address(self.dst_ip)

            return (
                0 <= int(self.src_port) <= 65535
                and 0 <= int(self.dst_port) <= 65535
            )

        except ValueError:
            return False

    @property
    def flow_key(self):
        if not self.supported:
            raise ValueError("Unsupported connection")

        endpoints = tuple(sorted((
            (self.src_ip, int(self.src_port)),
            (self.dst_ip, int(self.dst_port)),
        )))

        return self.protocol, endpoints


def to_microseconds(value):
    number = Decimal(value)

    if not number.is_finite() or number < 0:
        raise ValueError("Invalid timestamp or duration")

    return int(number * 1_000_000)


def read_connections(path):
    with open(path, encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):

            line = line.rstrip("\r\n")

            if not line.strip() or line.startswith("#"):
                continue

            try:
                fields = line.split("\t", 20)

                if len(fields) != 21:
                    raise ValueError(
                        "Unexpected number of tab-separated fields"
                    )

                tail = fields[20].split(maxsplit=2)

                if len(tail) != 3:
                    raise ValueError("Invalid label fields")

                raw_label = tail[1].lower()

                duration = (
                    None if fields[8] == "-"
                    else to_microseconds(fields[8])
                )

                yield Connection(
                    uid=fields[1],
                    start_us=to_microseconds(fields[0]),
                    duration_us=duration,
                    src_ip=fields[2],
                    src_port=fields[3],
                    dst_ip=fields[4],
                    dst_port=fields[5],
                    protocol=fields[6].upper(),
                    raw_label=raw_label,
                    label=LABELS.get(raw_label),
                    detailed_label=tail[2],
                )

            except (ValueError, ArithmeticError) as error:
                raise ValueError(
                    f"{path}:{line_number}: {error}"
                ) from error
