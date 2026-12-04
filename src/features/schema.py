"""Shared feature schema for training and inference."""

FEATURES = [
    "protocol",
    "duration_ms",
    "total_packets",
    "forward_packets",
    "backward_packets",
    "total_bytes",
    "forward_bytes",
    "backward_bytes",
    "mean_packet_size",
    "min_packet_size",
    "max_packet_size",
    "syn_count",
    "ack_count",
    "fin_count",
    "rst_count",
]

PROTOCOL_CODES = {
    "TCP": 6,
    "UDP": 17,
}

SCHEMA_VERSION = 1


def encode_row(row):
    """Convert a flow record into a numerical feature vector."""
    return [
        PROTOCOL_CODES[row[name]]
        if name == "protocol"
        else float(row[name])
        for name in FEATURES
    ]
