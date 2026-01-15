Do NOT run "sudo airmon-ng check kill", it will interfere with
Network Manager and it may shut down your ethernet connection too, 
which is used to connect remotely.

Commands to set adapter in monitor mode:

sudo ip link set wlxa8294888dcba down
sudo iw dev wlxa8294888dcba set type monitor
sudo ip link set wlxa8294888dcba up

sudo ip link set wlxa8294888dcba down
sudo iw dev wlxa8294888dcba set type managed
sudo ip link set wlxa8294888dcba up

If the interface of the app fails to run with an error like "couldn't connect to display...", run:
xhost +local:root

### RadioTap (radiotap.org)

```
struct ieee80211_radiotap_header {
        u_int8_t        it_version;     /* set to 0 */
        u_int8_t        it_pad;
        u_int16_t       it_len;         /* entire length */
        u_int32_t       it_present;     /* fields present */
} __attribute__((__packed__));
```

### Frame Control
Has 2 bytes
Byte 1:
0-1 Protocol Version
2-3 Type 00 = Management
4-7 Subtype 1000 for Beacon, 0101 for Probe Resp

Byte 2:
14 Protected

### Management Frame
AKM = Authentication Key Management

### RSN - Robust Security Network


### struct types
B - 1 byte (as int)
H - 2 bytes (as int)
I - 4 bytes (as int)
s - 1 byte (as bytes -- char[])
xs - specified nr of bytes (as bytes -- char[])
! - network (big endian)
< - little endian (radiotap is little endian)