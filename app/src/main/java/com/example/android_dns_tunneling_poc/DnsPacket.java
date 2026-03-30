package com.example.android_dns_tunneling_poc;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

public class DnsPacket {
    private static final String TAG = "TESTE_KSG455";
    private int transactionId;
    private int flags;
    private List<DnsQuestion> questions = new ArrayList<>();

    public DnsPacket () {
        this.transactionId = new Random().nextInt(0xFFFF);
        this.flags = DnsConstants.FLAGS_STANDARD_QUERY;
    }

    public DnsPacket (int transactionId, int flags) {
        this.transactionId = transactionId;
        this.flags = flags;
    }

    public DnsPacket addQuestion (String name, int type) {
        DnsQuestion question = new DnsQuestion(name, type);
        questions.add(question);
        return this;
    }

    public int getTransactionId(){
        return transactionId;
    }

    public List<DnsQuestion> getQuestions(){
        return questions;
    }

    public byte[] toBytes () throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);

        // Header - 12 bytes in total
        dos.writeShort(transactionId);          //                                    - 2 bytes
        dos.writeShort(flags);                  //                                    - 2 bytes
        dos.writeShort(questions.size());       // QDCOUNT  - Questions Count         - 2 bytes
        dos.writeShort(0x0000);              // ANCOUNT  - Answer Count            - 2 bytes
        dos.writeShort(0x0000);              // NSCOUNT  - Authority RRs Count     - 2 bytes
        dos.writeShort(0x0000);              // ARCOUNT  - Additional RRs Count    - 2 bytes

        // Questions
        for (DnsQuestion question : questions) {
            writeQName(dos, question.name);
            dos.writeShort(question.type);
            dos.writeShort(DnsConstants.CLASS_IN);
        }

        return baos.toByteArray();
    }

    // Example: 3www6google3com0
    private void writeQName (DataOutputStream dos, String name) throws IOException {
        String[] labels = name.split("\\.");
        for (String label : labels) {
            byte[] labelBytes = label.getBytes(StandardCharsets.UTF_8);
            dos.writeByte(labelBytes.length);
            dos.write(labelBytes);
        }
        dos.writeByte(0x00); // Null byte end labels, see example above
    }

    public static class DnsQuestion {
        String name;
        int type;

        DnsQuestion(String name, int type) {
            this.name = name;
            this.type = type;
        }

    }

}
