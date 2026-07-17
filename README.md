Commands to set adapter in monitor mode:
`sudo ip link set <adapter_name> down`
`sudo iw dev <adapter_name> set type monitor`
`sudo ip link set <adapter_name> up`

Rollback:
`sudo ip link set <adapter_name> down`
`sudo iw dev <adapter_name> set type managed`
`sudo ip link set <adapter_name> up`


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

### struct types
B - 1 byte (as int)
H - 2 bytes (as int)
I - 4 bytes (as int)
s - 1 byte (as bytes -- char[])
xs - specified nr of bytes (as bytes -- char[])
! - network (big endian)
< - little endian (radiotap is little endian)