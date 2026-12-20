"""Bounded strict protobuf reader for a single TRON TriggerSmartContract payment."""


def fields(data):
    if not data or len(data) > 65536:
        raise ValueError("invalid protobuf length")
    pos = 0
    result = []

    def varint():
        nonlocal pos
        value = 0
        for shift in range(0, 70, 7):
            if pos >= len(data):
                raise ValueError("truncated varint")
            byte = data[pos]
            pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError("varint overflow")

    while pos < len(data):
        tag = varint()
        number, wire = tag >> 3, tag & 7
        if number == 0:
            raise ValueError("invalid field")
        if wire == 0:
            value = varint()
        elif wire == 2:
            length = varint()
            if pos + length > len(data):
                raise ValueError("truncated field")
            value = data[pos : pos + length]
            pos += length
        else:
            raise ValueError("unsupported wire type")
        result.append((number, value))
    return result


def unique(data):
    result = {}
    for key, value in fields(data):
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def transfer_contract(raw):
    from app.addresses import base58check_encode

    top = unique(raw)
    if (
        not set(top) <= {1, 3, 4, 8, 10, 11, 12, 14, 18}
        or 11 not in top
        or top.get(10)
        or top.get(12)
    ):
        raise ValueError("unsupported transaction")
    contract = unique(top[11])
    if set(contract) - {1, 2, 5} or contract.get(1) != 31 or contract.get(5, 0) != 0:
        raise ValueError("invalid contract")
    parameter = unique(contract[2])
    if (
        set(parameter) != {1, 2}
        or parameter[1] != b"type.googleapis.com/protocol.TriggerSmartContract"
    ):
        raise ValueError("invalid Any")
    trigger = unique(parameter[2])
    if set(trigger) - {1, 2, 3, 4, 5, 6}:
        raise ValueError("unknown trigger field")
    owner, address = trigger[1], trigger[2]
    if len(owner) != 21 or owner[0] != 65 or len(address) != 21 or address[0] != 65:
        raise ValueError("invalid address")
    return (
        base58check_encode(owner),
        base58check_encode(address),
        trigger[4],
        any(trigger.get(k, 0) != 0 for k in (3, 5, 6)),
    )
