# xdp-transit • Native USB-C ring transit

The physical cycle is node-a → node-b → node-c → node-d → node-e →
node-f → node-g → node-h → node-a. The repository workload inventory
assigns loopback suffixes 1, 4, 5, 3, 8, 7, 6, 2 in that order. The loader
uses one local address and seven remote OSPF host routes in 192.0.2.1–17 (RFC 5737).
It reads both active interfaces and ECMP legs from Linux. Hostname suffixes
and USB socket positions do not determine forwarding.

Both drivers give XDP synthetic Ethernet followed by IP. Both remove Ethernet
on transmit and copy IP into the existing coherent TRB staging buffer or URB.
Redirect avoids skb allocation but still copies bytes. The xHCI carry path
copies each reassembled frame into an independent page for XDP ownership.
Attaching requires a linear frame that fits the driver's RX allocation.

Only trusted ring traffic should use this switch. Redirect bypasses FORWARD
firewall rules, conntrack and qdiscs. IPv4 forwarding must already be enabled.
The exact destination hash limits transit to remote loopbacks. A live FIB
lookup chooses a permitted output and checks for route changes. Missing routes,
new next hops, same-port forwarding, malformed headers, fragments, IP options,
TTL expiry, local IPs, OSPF, BFD and TCP port 22 stay in Linux. The MTU check
conservatively reserves 14 bytes on both legs for ARPHRD_NONE compatibility.
TTL and checksum change only after DEVMAP selects a port. Later TX failures
can still drop packets.

## Local gates

Run from this directory with Linux 7.0 headers, clang, libbpf development
headers, bpftool, iproute2, ethtool, Python 3 and pytest.

```sh
make -C ../../driver/host
make -C ../../driver/target
python3 ../../driver/target/scripts/sync-dbgnet-patch.py --check
make -C ../../driver/host clean
make -C ../../driver/target clean
make test
sudo python3 -IB netns-smoke.py
```

The smoke test creates a private network namespace, loads the actual object,
checks map values and native links, sends one frame across veth pairs, compares
all bytes and unpins its objects. It needs mounted bpffs and creates no host
interfaces. The C harness runs the production packet function with stub helpers.

## Single-node canary

Use the two upgraded DbC ports in the same order throughout. Check that the
host driver has xdp_ndo_xmit enabled. Keep out-of-band access and monitor FRR
on both neighbors during the canary. The loader uses vtysh JSON and requires
Full OSPF and Up BFD for both peer addresses.

```sh
sudo ./xdp-wormhole-ctl.py plan --ports sl0 sl1
sudo ./xdp-wormhole-ctl.py attach --ports sl0 sl1 --seconds 10
sudo ./xdp-wormhole-ctl.py verify --ports sl0 sl1 --seconds 30
sudo ./xdp-wormhole-ctl.py stats
sudo ethtool -S sl0
sudo ethtool -S sl1
sudo ./xdp-wormhole-ctl.py rollback
```

Attach creates exclusive pins in /sys/fs/bpf/bd_usbc_wormhole and rolls back
on errors, including partial attachment. Detach and rollback remove only this
installation's named pins. Existing XDP links are never replaced. Verification
compares pinned links and maps with the current plan and samples FRR each
second. It cannot exclude a flap between samples. On route drift or any
adjacency issue, roll back. Reattach after convergence to refresh the maps.

Per-CPU keys 0, 1 and 2 count bypass, redirect selection and missing DEVMAP
port respectively. Driver xdp_pass, xdp_drop and xdp_redirect count RX actions.
xdp_xmit and xdp_xmit_err report TX staging and rejection. Check ordinary TX
errors separately for asynchronous controller or URB completion failures.
