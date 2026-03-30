package com.example.android_dns_tunneling_poc;

import androidx.annotation.NonNull;

import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

public class DnsResponse {
    private static final String TAG = "TESTE_KSG455";
    private int transactionId;
    private int flags;
    private List<DnsRecord> answers = new ArrayList<>();

    public DnsResponse(byte[] rawData) throws Exception {
        ByteBuffer buffer = ByteBuffer.wrap(rawData);

        // Header parsing
        this.transactionId = buffer.getShort() & 0xFFFF;
        this.flags = buffer.getShort();
        int questionCount = buffer.getShort() & 0xFFFF;
        int answerCount = buffer.getShort() & 0xFFFF;

        // Jump over Authority (2 bytes) and Additional counters (2 bytes)
        buffer.getInt();


        // Jump over Questions
        for (int i = 0; i < questionCount; i++) {
            skipName(buffer);
            // Jump over QTYPE and QCLASS
            buffer.getInt();
        }


        // Answers
        for (int i = 0; i < answerCount; i++) {
            DnsRecord dnsRecord = parseRecord(buffer);
            answers.add(dnsRecord);
        }

    }

    public void skipName(ByteBuffer buffer) {
        while (true) {
            int lenghtByte = buffer.get(buffer.position()) & 0xFF;

            // Case 1: Root label
            // Null byte (0x00) indicates that the sequence of labels has ended
            if (lenghtByte == 0x00) {
                buffer.get();
                break;
            }

            // Case 2: Compression Pointer
            // A pointer start with: [11xx xxxx][xxxx xxxx] so we need to apply a mask to 1100 bits that is 0xC0
            if ((lenghtByte & 0xC0) == 0xC0){
                buffer.getShort();
                break;
            }

            // Case 3: Standard label
            // The byte represents the lenght of following text. E.g: [0x03] 'w''w''w' [0x06] 'g''o''o''g''l''e' ...
            buffer.get();
            buffer.position(buffer.position() + lenghtByte);
        }
    }

    public DnsRecord parseRecord(ByteBuffer buffer) throws Exception {
        // jump over record name
        skipName(buffer);

        int responseType = buffer.getShort() & 0xFFFF;
        int responseClass =  buffer.getShort() & 0xFFFF;
        long responseTtl = buffer.getInt() & 0xFFFFFFFFL;
        int dataLength = buffer.getShort() & 0xFFFF;

        String parsedData = "";

        if (responseType == DnsConstants.TYPE_A) {
            byte[] ipBytes = new byte[4];
            buffer.get(ipBytes);
            parsedData = InetAddress.getByAddress(ipBytes).getHostAddress();
        }

        else if (responseType == DnsConstants.TYPE_AAAA) {
            byte[] ip6Bytes = new byte[16];
            buffer.get(ip6Bytes);
            parsedData = InetAddress.getByAddress(ip6Bytes).getHostAddress();
        }

        else if (responseType == DnsConstants.TYPE_TXT) {
            int txtLen = buffer.get() & 0xFF;
            byte[] txtBytes = new byte[txtLen];
            buffer.get(txtBytes);
            parsedData = new String(txtBytes, StandardCharsets.UTF_8);
            // Padding adjust if necessary
            if (dataLength > txtLen + 1) {
                buffer.position(buffer.position() + (dataLength - (txtLen + 1)));
            }
        }

        else {
            // Jump non implemented types
            buffer.position(buffer.position() + dataLength);
            parsedData = "Type not supported (" + responseType + ")";
        }

        return new DnsRecord(responseType, responseTtl, parsedData);
    }

    public List<DnsRecord> getAnswers(){
        return answers;
    }

    public int getTransactionId(){
        return transactionId;
    }

    public static class DnsRecord {
        public int type;
        public long ttl;
        public String data;

        DnsRecord (int type, long ttl, String data) {
            this.type = type;
            this.ttl = ttl;
            this.data = data;
        }

        @NonNull
        @Override
        public String toString() {
            return "Record{type= " + type + ", data= '" + data + "'}";
        }
    }
}