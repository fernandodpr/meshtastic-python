"""Code for IP tunnel over a mesh

# Note python-pytuntap was too buggy
# using pip3 install pytap2
# make sure to "sudo setcap cap_net_admin+eip /usr/bin/python3.8" so python can access tun device without being root
# sudo ip tuntap del mode tun tun0
# sudo bin/run.sh --port /dev/ttyUSB0 --setch-shortfast
# sudo bin/run.sh --port /dev/ttyUSB0 --tunnel --debug
# ssh -Y root@192.168.10.151 (or dietpi), default password p
# ncat -e /bin/cat -k -u -l 1235
# ncat -u 10.115.64.152 1235
# ping -c 1 -W 20 10.115.64.152
# ping -i 30 -W 30 10.115.64.152

# FIXME: use a more optimal MTU
"""

import logging
import platform
import threading

from pubsub import pub # type: ignore[import-untyped]
from pytap2 import TapDevice
import subprocess

class IPRouteTapDevice(TapDevice):
    """Wrapper around TapDevice that uses the modern `ip` command instead of the deprecated `ifconfig`."""

    def up(self):
        """Bring up device using iproute2."""
        ret = subprocess.call(["ip", "link", "set", "dev", self.name, "up"])
        if ret != 0:
            raise Exception(f"Failed to bring up interface {self.name}")

    def down(self):
        """Bring down device using iproute2."""
        ret = subprocess.call(["ip", "link", "set", "dev", self.name, "down"])
        if ret != 0:
            raise Exception(f"Failed to bring down interface {self.name}")

    def ifconfig(self, **args):
        """Configure interface using iproute2 instead of ifconfig.
        Only supports IP address setup as that's what meshtastic needs.
        """
        if "address" in args and "netmask" in args:
            addr = args["address"]
            # Convert netmask to CIDR roughly based on standard masks since meshtastic only uses simple ones
            mask = args["netmask"]
            cidr = "24" if mask == "255.255.255.0" else "16" if mask == "255.255.0.0" else "8"
            
            # Count set bits in netmask specifically for accurate CIDR
            cidr = sum(bin(int(x)).count('1') for x in mask.split('.'))

            ret = subprocess.call(["ip", "addr", "add", f"{addr}/{cidr}", "dev", self.name])
            if ret != 0:
                raise Exception(f"Failed to set IP address for {self.name}")

        if "mtu" in args:
            ret = subprocess.call(["ip", "link", "set", "dev", self.name, "mtu", str(args["mtu"])])
            if ret != 0:
                raise Exception(f"Failed to set MTU for {self.name}")
            self._mtu = args["mtu"]

from meshtastic.protobuf import portnums_pb2
from meshtastic import mt_config
from meshtastic.util import ipstr, readnet_u16

logger = logging.getLogger(__name__)

def onTunnelReceive(packet, interface):  # pylint: disable=W0613
    """Callback for received tunneled messages from mesh."""
    logger.debug(f"in onTunnelReceive()")
    tunnelInstance = mt_config.tunnelInstance
    tunnelInstance.onReceive(packet)

def onTextReceive(packet, interface):
    """Callback for received text messages to print tunnel announces"""
    try:
        p = packet.get("decoded", {}).get("text", "")
        if p.startswith("Starting IP tunnel on"):
            logger.info(f"Tunnel announce received: {p}")
    except Exception as e:
        logger.debug(f"Error parsing text message in tunnel: {e}")


class Tunnel:
    """A TUN based IP tunnel over meshtastic"""

    class TunnelError(Exception):
        """An exception class for general tunnel errors"""
        def __init__(self, message):
            self.message = message
            super().__init__(self.message)

    def __init__(self, iface, subnet: str="10.115", netmask: str="255.255.0.0", channelIndex: int=0, no_tun: bool=False, announce: bool=False) -> None:
        """
        Constructor

        iface is the already open MeshInterface instance
        subnet is used to construct our network number (normally 10.115.x.x)
        """
        self.channelIndex = channelIndex
        self.no_tun = no_tun
        self.announce = announce

        if not iface:
            raise Tunnel.TunnelError("Tunnel() must have a interface")

        if not subnet:
            raise Tunnel.TunnelError("Tunnel() must have a subnet")

        if not netmask:
            raise Tunnel.TunnelError("Tunnel() must have a netmask")

        self.iface = iface
        
        import ipaddress
        
        if "/" in subnet:
            # We got a CIDR notation like 172.28.251.0/24
            network_str = subnet
        else:
            # Ensure subnet has 4 octets so ipaddress.IPv4Network doesn't crash
            parts = subnet.split('.')
            while len(parts) < 4:
                parts.append("0")
            network_str = f"{'.'.join(parts)}/{netmask}"

        if platform.system() != "Linux":
            raise Tunnel.TunnelError("Tunnel() can only be run instantiated on a Linux system")

        mt_config.tunnelInstance = self

        try:
            self._network = ipaddress.IPv4Network(network_str, strict=False)
            
            # Save for backwards compatibility variables
            self.subnetPrefix = str(self._network.network_address)
            self.netmask = str(self._network.netmask)
            
            available_hosts = max(0, (1 << (32 - self._network.prefixlen)) - 2)
            
            # Count how many total nodes we have in the mesh (including ourselves ideally, but nodes dict is fine)
            if self.iface.nodes and len(self.iface.nodes) > available_hosts:
                logger.error(f"Network capacity exceeded: Your subnet /{self._network.prefixlen} only supports {available_hosts} hosts, but there are {len(self.iface.nodes)} nodes in your mesh.")
                raise Tunnel.TunnelError(f"Mesh has {len(self.iface.nodes)} nodes, but subnet /{self._network.prefixlen} only supports {available_hosts}. Please choose a larger subnet.")
        except ValueError as e:
            logger.warning(f"Could not validate subnet capacity: {e}")
            self._network = None
            self.subnetPrefix = subnet
            self.netmask = netmask

        """A list of chatty UDP services we should never accidentally
        forward to our slow network"""
        self.udpBlacklist = {
            1900,  # SSDP
            5353,  # multicast DNS
            9001,  # Yggdrasil multicast discovery
            64512, # cjdns beacon
        }

        """A list of TCP services to block"""
        self.tcpBlacklist = {
            5900,  # VNC (Note: Only adding for testing purposes.)
        }

        """A list of protocols we ignore"""
        self.protocolBlacklist = {
            0x02,  # IGMP
            0x80,  # Service-Specific Connection-Oriented Protocol in a Multilink and Connectionless Environment
        }

        # A new non standard log level that is lower level than DEBUG
        self.LOG_TRACE = 5

        # TODO: check if root?
        logger.info(
            "Starting IP to mesh tunnel (you must be root for this *pre-alpha* "
            "feature to work).  Mesh members:"
        )

        pub.subscribe(onTunnelReceive, "meshtastic.receive.data.IP_TUNNEL_APP")
        pub.subscribe(onTextReceive, "meshtastic.receive.text")
        
        myAddr = self._nodeNumToIp(self.iface.myInfo.my_node_num)
        logger.info(f"Our Node {self.iface.myInfo.my_node_num} has IP address {myAddr}")

        if self.iface.nodes:
            for node in self.iface.nodes.values():
                nodeId = node["user"]["id"]
                ip = self._nodeNumToIp(node["num"])
                logger.info(f"Node { nodeId } has IP address { ip }")

        logger.debug("creating TUN device with MTU=200")
        # FIXME - figure out real max MTU, it should be 240 - the overhead bytes for SubPacket and Data
        self.tun = None
        if self.iface.noProto or self.no_tun:
            logger.warning(
                f"Not creating a TapDevice() because it is disabled by noProto or no_tun is set"
            )
        else:
            self.tun = IPRouteTapDevice(name="mesh")
            self.tun.up()
            self.tun.ifconfig(address=myAddr, netmask=netmask, mtu=200)

        self._rxThread = None
        if self.iface.noProto or self.no_tun:
            logger.warning(
                f"Not starting TUN reader because it is disabled by noProto or no_tun is set"
            )
        else:
            logger.debug(f"starting TUN reader, our IP address is {myAddr}")
            self._rxThread = threading.Thread(
                target=self.__tunReader, args=(), daemon=True
            )
            self._rxThread.start()
            
        if self.announce:
            logger.info(f"Announcing node IP {myAddr} to the mesh on channel {self.channelIndex}")
            message = f"Starting IP tunnel on {myAddr}"
            self.iface.sendText(message, wantAck=False, channelIndex=self.channelIndex)

    def onReceive(self, packet):
        """onReceive"""
        p = packet["decoded"]["payload"]
        if packet["from"] == self.iface.myInfo.my_node_num:
            logger.debug("Ignoring message we sent")
        else:
            logger.info(f"Received mesh tunnel message from nodeNum={packet.get('from')} type={type(p)} len={len(p)}")
            # we don't really need to check for filtering here (sender should have checked),
            # but this provides useful debug printing on types of packets received
            if not self.iface.noProto:
                if not self._shouldFilterPacket(p) and self.tun is not None:
                    self.tun.write(p)

    def _shouldFilterPacket(self, p):
        """Given a packet, decode it and return true if it should be ignored"""
        protocol = p[8 + 1]
        srcaddr = p[12:16]
        destAddr = p[16:20]
        subheader = 20
        ignore = False  # Assume we will be forwarding the packet
        
        # Block Multicast IP range (224.0.0.0 - 239.255.255.255)
        if destAddr[0] >= 224 and destAddr[0] <= 239:
            ignore = True
            logger.debug(f"ignoring multicast packet dest={ipstr(destAddr)}")
        elif protocol in self.protocolBlacklist:
            ignore = True
            logger.log(
                self.LOG_TRACE, f"Ignoring blacklisted protocol 0x{protocol:02x}"
            )
        elif protocol == 0x01:  # ICMP
            icmpType = p[20]
            icmpCode = p[21]
            checksum = p[22:24]
            # pylint: disable=line-too-long
            logger.debug(
                f"forwarding ICMP message src={ipstr(srcaddr)}, dest={ipstr(destAddr)}, type={icmpType}, code={icmpCode}, checksum={checksum}"
            )
            # reply to pings (swap src and dest but keep rest of packet unchanged)
            # pingback = p[:12]+p[16:20]+p[12:16]+p[20:]
            # tap.write(pingback)
        elif protocol == 0x11:  # UDP
            srcport = readnet_u16(p, subheader)
            destport = readnet_u16(p, subheader + 2)
            if destport in self.udpBlacklist:
                ignore = True
                logger.log(self.LOG_TRACE, f"ignoring blacklisted UDP port {destport}")
            else:
                logger.debug(f"forwarding udp srcport={srcport}, destport={destport}")
        elif protocol == 0x06:  # TCP
            srcport = readnet_u16(p, subheader)
            destport = readnet_u16(p, subheader + 2)
            if destport in self.tcpBlacklist:
                ignore = True
                logger.log(self.LOG_TRACE, f"ignoring blacklisted TCP port {destport}")
            else:
                logger.debug(f"forwarding tcp srcport={srcport}, destport={destport}")
        else:
            logger.warning(
                f"forwarding unexpected protocol 0x{protocol:02x}, "
                "src={ipstr(srcaddr)}, dest={ipstr(destAddr)}"
            )

        return ignore

    def __tunReader(self):
        tap = self.tun
        logger.debug("TUN reader running")
        while True:
            p = tap.read()
            # logger.debug(f"IP packet received on TUN interface, type={type(p)}")
            destAddr = p[16:20]

            if not self._shouldFilterPacket(p):
                self.sendPacket(destAddr, p)

    def _ipToNodeId(self, ipAddr):
        import ipaddress
        # Reconstruct the string IP from the packet's 4 bytes
        ip_str = f"{ipAddr[0]}.{ipAddr[1]}.{ipAddr[2]}.{ipAddr[3]}"
        
        try:
            if not getattr(self, "_network", None):
                if "/" in self.subnetPrefix:
                    self._network = ipaddress.IPv4Network(self.subnetPrefix, strict=False)
                else:
                    self._network = ipaddress.IPv4Network(f"{self.subnetPrefix}/{self.netmask}", strict=False)
                
            network = self._network
            ip_obj = ipaddress.IPv4Address(ip_str)
            
            # If it's the broadcast address of our subnet, treat it as ^all
            if ip_obj == network.broadcast_address:
                return "^all"
                
            # For a normal IP, calculate its "host offset" within the subnet
            host_offset = int(ip_obj) - int(network.network_address)
            
            for node in self.iface.nodes.values():
                # We map the lower N bits of the nodeNum to the host offset,
                # where N is the number of bits in the host portion of the subnet.
                host_bits = 32 - network.prefixlen
                node_mask = (1 << host_bits) - 1
                
                nodeNum = node["num"] & node_mask
                if nodeNum == host_offset:
                    return node["user"]["id"]
        except ValueError as e:
            logger.warning(f"Error parsing IP {ip_str} or subnet: {e}")
            
        return None

    def _nodeNumToIp(self, nodeNum):
        import ipaddress
        try:
            if not getattr(self, "_network", None):
                if "/" in self.subnetPrefix:
                    self._network = ipaddress.IPv4Network(self.subnetPrefix, strict=False)
                else:
                    self._network = ipaddress.IPv4Network(f"{self.subnetPrefix}/{self.netmask}", strict=False)
                
            network = self._network
            host_bits = 32 - network.prefixlen
            node_mask = (1 << host_bits) - 1
            
            # The host offset is just the lowest bits of the nodeNum
            host_offset = nodeNum & node_mask
            
            # Add the offset to the base network address
            # (If offset is 0, it would be the network address itself, so we might want to avoid that, 
            # but this keeps it consistent with the deterministic mapping)
            ip_int = int(network.network_address) + host_offset
            ip_obj = ipaddress.IPv4Address(ip_int)
            return str(ip_obj)
        except ValueError as e:
            logger.error(f"Invalid subnet provided for tunnel: {e}")
            # Fallback to the old broken behavior just in case so it doesn't crash on init completely
            return f"{self.subnetPrefix}.{(nodeNum >> 8) & 0xff}.{nodeNum & 0xff}"

    def sendPacket(self, destAddr, p):
        """Forward the provided IP packet into the mesh"""
        nodeId = self._ipToNodeId(destAddr)
        if nodeId is not None:
            logger.debug(
                f"Forwarding packet bytelen={len(p)} dest={ipstr(destAddr)}, destNode={nodeId}, channelIndex={self.channelIndex}"
            )
            self.iface.sendData(p, nodeId, portnums_pb2.IP_TUNNEL_APP, wantAck=False, channelIndex=self.channelIndex)
        else:
            logger.warning(
                f"Dropping packet because no node found for destIP={ipstr(destAddr)}"
            )

    def close(self):
        """Close"""
        self.tun.close()
