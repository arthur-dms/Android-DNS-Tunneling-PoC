package com.example.android_dns_tunneling_poc;

import android.util.Base64;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.HashMap;
import java.util.Map;

public class Assembler {
    private static final String TAG = "DNS-TUNNELING-MAIN-ACTIVITY -> ASSEMBLER";
    private final Map<Integer, byte[]> receivedChunks = new HashMap<>();
    private int totalExpectedChunks = 28;

    /**
     * Processa um payload recebido via DNS TXT.
     * Espera-se que o payload seja Base64( Header(4 bytes) + ImageChunk )
     */
    public void processPayload(String base64Data) {
        try {
            // 1. Decodifica o transporte (Base64 externo do TXT)
            byte[] hybridPacket = Base64.decode(base64Data, Base64.URL_SAFE);
            ByteBuffer buffer = ByteBuffer.wrap(hybridPacket);

            // 2. Parse do Header (definido como !I)
            int sequenceId = buffer.getInt();

            // 3. Extrai o payload
            byte[] payloadChunk = new byte[buffer.remaining()];
            buffer.get(payloadChunk);

            // 4. Armazena
            synchronized (receivedChunks) {
                if (!receivedChunks.containsKey(sequenceId)) {
                    receivedChunks.put(sequenceId, payloadChunk);
                    Log.d(TAG, "Chunk received: " + sequenceId + "/" + totalExpectedChunks);
                }
            }

        } catch (Exception e) {
            Log.e(TAG, "Erro ao processar chunk: " + e.getMessage());
        }
    }

    public boolean isComplete() {
        return totalExpectedChunks > 0 && receivedChunks.size() == totalExpectedChunks;
    }

    public byte[] assemble() {
        if (!isComplete()) {
            return null;
        }

        ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
        try {
            for (int i = 0; i < totalExpectedChunks; i++) {
                byte[] chunk = receivedChunks.get(i);
                if (chunk != null) {
                    outputStream.write(chunk);
                }
            }
            return outputStream.toByteArray();
        } catch (Exception e) {
            e.printStackTrace();
            return null;
        }
    }

    public void reset() {
        receivedChunks.clear();
        totalExpectedChunks = -1;
    }

    public int getProgress() {
        return receivedChunks.size();
    }
}