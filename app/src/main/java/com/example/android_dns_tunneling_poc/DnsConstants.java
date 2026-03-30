package com.example.android_dns_tunneling_poc;

public class DnsConstants {
    // RESOURCE RECORD TYPES (QTYPE)
    // RFC 1035
    public static final int TYPE_A           = 0x0001; // IPv4 Address
    public static final int TYPE_NS          = 0x0002; // Name Server
    public static final int TYPE_CNAME       = 0x0005; // Canonical Name (Alias)
    public static final int TYPE_SOA         = 0x0006; // Start of Authority
    public static final int TYPE_PTR         = 0x000C; // Pointer (Reverse) DNS
    public static final int TYPE_MX          = 0x000F; // Mail Exchange
    public static final int TYPE_TXT         = 0x0010; // Text Strings
    public static final int TYPE_AAAA        = 0x001C; // IPv6 Address
    public static final int TYPE_SRV         = 0x0021; // Service Locator
    public static final int TYPE_ANY         = 0x00FF; // Request for all records


    // CLASSES (QCLASS)
    public static final int CLASS_IN         = 0x0001; // Internet (Standard)
    public static final int CLASS_CH         = 0x0003; // Chaos
    public static final int CLASS_ANY        = 0x00FF; // Any class


    // FLAGS
    // Header structure (16 bits): QR | Opcode (4) | AA | TC | RD | RA | Z (3) | RCODE (4)
    public static final int FLAGS_STANDARD_QUERY   = 0x0100;

    // QR (Query / Response): 0 = Query, 1 = Response
    public static final int FLAG_QR_RESPONSE = 0x8000;

    // OpCodes
    public static final int OP_STANDARD      = 0x0000;
    public static final int OP_INVERSE       = 0x0800;
    public static final int OP_STATUS        = 0x1000;

    // Individuals Flags
    public static final int FLAG_AA          = 0x0400;
    public static final int FLAG_TC          = 0x0200;
    public static final int FLAG_RD          = 0x0100;
    public static final int FLAG_RA          = 0x0080;


    // RESPONSE CODES (RCODE)
    public static final int RCODE_NO_ERROR   = 0x0000; // Success
    public static final int RCODE_FORMER     = 0x0001; // Format Error
    public static final int RCODE_SERVFAIL   = 0x0002; // Server Failure
    public static final int RCODE_NXDOMAIN   = 0x0003; // Non-Existent Domain
    public static final int RCODE_NOTIMP     = 0x0004; // Not Implemented
    public static final int RCODE_REFUSED    = 0x0005; // Refused


}
