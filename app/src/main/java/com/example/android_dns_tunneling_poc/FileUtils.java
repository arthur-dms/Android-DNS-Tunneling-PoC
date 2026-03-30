package com.example.android_dns_tunneling_poc;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.net.Uri;
import android.os.Environment;
import android.provider.MediaStore;
import android.provider.OpenableColumns;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

public class FileUtils {

    private static final String TAG = "DNS-TUNNELING-MAIN-ACTIVITY -> FILE-UTILS";

    public static byte[] getBytesFromUri(Context context, Uri uri) {
        try (InputStream inputStream = context.getContentResolver().openInputStream(uri);
             ByteArrayOutputStream byteBuffer = new ByteArrayOutputStream()) {

            if (inputStream == null) return new byte[0];

            int bufferSize = 1024;
            byte[] buffer = new byte[bufferSize];
            int len;
            while ((len = inputStream.read(buffer)) != -1) {
                byteBuffer.write(buffer, 0, len);
            }
            return byteBuffer.toByteArray();
        } catch (Exception e) {
            e.printStackTrace();
            return new byte[0];
        }
    }

    public static String getFileName(Context context, Uri uri) {
        String result = null;
        if (uri.getScheme().equals("content")) {
            try (Cursor cursor = context.getContentResolver().query(uri, null, null, null, null)) {
                if (cursor != null && cursor.moveToFirst()) {
                    int index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                    if(index >= 0) {
                        result = cursor.getString(index);
                    }
                }
            }
        }
        if (result == null) {
            result = uri.getPath();
            int cut = result.lastIndexOf('/');
            if (cut != -1) {
                result = result.substring(cut + 1);
            }
        }
        return result;
    }

    public static void saveBitmapToGallery(Context context, Bitmap bitmap, String filename) {
        OutputStream fos;
        Uri imageUri = null;
        ContentResolver resolver = context.getContentResolver();

        try {
            ContentValues contentValues = new ContentValues();
            contentValues.put(MediaStore.MediaColumns.DISPLAY_NAME, filename + "_" + System.currentTimeMillis() + ".jpeg");
            contentValues.put(MediaStore.MediaColumns.MIME_TYPE, "image/jpeg");
            contentValues.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_PICTURES);
            contentValues.put(MediaStore.MediaColumns.IS_PENDING, 1);

            imageUri = resolver.insert(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, contentValues);

            if (imageUri == null) {
                throw new IOException("Falha ao criar registro no MediaStore");
            }

            fos = resolver.openOutputStream(imageUri);
            if (!bitmap.compress(Bitmap.CompressFormat.JPEG, 100, fos)) {
                throw new IOException("Falha ao salvar bitmap");
            }

            fos.flush();
            fos.close();

            contentValues.clear();
            contentValues.put(MediaStore.MediaColumns.IS_PENDING, 0);
            resolver.update(imageUri, contentValues, null, null);

        } catch (IOException e) {
            // Se der erro, tenta limpar o registro vazio criado
            if (imageUri != null) {
                resolver.delete(imageUri, null, null);
            }
            e.printStackTrace();
        }
    }

    public static List<byte[]> prepareSequencedBytesChunks(byte[] imageData, int maxPayloadSize) {
        int headerSize = 8; // 4 bytes (seq) + 4 bytes (total)
        int chunkBodySize = maxPayloadSize - headerSize;
        int totalLen = imageData.length;
        int totalChunksCount = (int) Math.ceil((double) totalLen / chunkBodySize);

        List<byte[]> sequencedChunks = new ArrayList<>();

        for (int seqId = 0; seqId < totalChunksCount; seqId++) {
            int start = seqId * chunkBodySize;
            int end = Math.min(start + chunkBodySize, totalLen);
            byte[] chunkBody = new byte[end - start];
            System.arraycopy(imageData, start, chunkBody, 0, end - start);

            // Criar header (big-endian)
            ByteBuffer header = ByteBuffer.allocate(8)
                    .order(ByteOrder.BIG_ENDIAN)
                    .putInt(seqId)
                    .putInt(totalChunksCount);
            header.flip();

            // Combinar header + corpo
            byte[] rawChunk = new byte[header.remaining() + chunkBody.length];
            System.arraycopy(header.array(), 0, rawChunk, 0, header.remaining());
            System.arraycopy(chunkBody, 0, rawChunk, header.remaining(), chunkBody.length);

            sequencedChunks.add(rawChunk);
        }

        Log.d(TAG, "Imagem particionada em " + sequencedChunks.size() + " chunnks");

        return sequencedChunks;
    }
}