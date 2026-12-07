"""Exercise local IPv4 broadcast forwarding with a simulated TUN and raw socket."""
import errno
import socket
import struct
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'native'))

import engine
from packets import checksum


SOURCE = '192.0.2.10'
BROADCAST = '255.255.255.255'
UNICAST = '198.51.100.20'


def datagram(destination, payload):
    addresses = socket.inet_aton(SOURCE) + socket.inet_aton(destination)
    udp_length = 8 + len(payload)
    udp = struct.pack('!HHHH', 12345, 443, udp_length, 0) + payload
    udp_checksum = checksum(addresses + struct.pack('!BBH', 0, 17, udp_length) + udp)
    udp = udp[:6] + struct.pack('!H', udp_checksum or 0xffff) + payload
    ip = struct.pack('!BBHHHBBH', 0x45, 0, 20 + udp_length, 1, 0, 64, 17, 0) + addresses
    return ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:] + udp


def test_limited_broadcast():
    first = datagram(BROADCAST, b'first broadcast')
    ordinary = datagram(UNICAST, b'unicast')
    last = datagram(BROADCAST, b'last broadcast')
    forwarded = []
    raw = Mock()
    allow_broadcast = call(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)

    def sendto(data, address):
        if address[0] == BROADCAST and allow_broadcast not in raw.setsockopt.call_args_list:
            raise PermissionError(errno.EACCES, 'Broadcast requires SO_BROADCAST')
        forwarded.append((data, address))

    raw.sendto.side_effect = sendto
    strategy = Mock()
    strategy.udp_profile.return_value = None
    fd = 7
    os_stub = SimpleNamespace(
        O_RDWR=2, geteuid=lambda: 0, getpid=lambda: 42,
        open=Mock(return_value=fd), close=Mock(),
        path=Mock(wraps=engine.os.path, exists=Mock(return_value=False)),
        read=Mock(side_effect=[first, ordinary, last]),
    )
    ip = Mock()
    ip.check_output.side_effect = [
        b'1.1.1.1 via 192.0.2.1 dev wlan0 src 192.0.2.10', b'', b'',
    ]
    events = Mock()
    args = ['engine.py', '--targets', 'all', '--strategy', 'simple']

    # Stop the event loop after the last packet, using the normal parent check.
    os_stub.getppid = Mock(side_effect=[42, 42, 42, 1])
    args += ['--parent', '42']
    with patch.dict(sys.modules, {'fcntl': Mock(), 'quic': Mock()}), \
            patch.object(sys, 'argv', args), \
            patch.multiple(engine, os=os_stub, subprocess=ip, emit=events,
                           signal=Mock(), reverse_path_mode=lambda interface: 2), \
            patch.object(engine.select, 'select', return_value=([fd], [], [])), \
            patch.object(engine.socket, 'socket', return_value=raw), \
            patch.object(engine, 'Strategy', return_value=strategy):
        engine.main()

    assert forwarded == [
        (first, (BROADCAST, 0)), (ordinary, (UNICAST, 0)), (last, (BROADCAST, 0)),
    ]
    assert [request.args[0].dst for request in strategy.udp_profile.call_args_list] == [UNICAST]
    assert events.call_args.args == ('stopped',)
    assert events.call_args.kwargs['counters']['broadcast_forwarded'] == 2
    os_stub.close.assert_called_once_with(fd)


if __name__ == '__main__':
    test_limited_broadcast()
    print('PASS: limited broadcasts forwarded unchanged, unicast still reaches strategy')
