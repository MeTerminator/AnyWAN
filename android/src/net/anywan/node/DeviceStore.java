package net.anywan.node;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.provider.Settings;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

final class DeviceStore {
    private static final String ALIAS = "anywan-device-key";
    private final Context context;
    private final SharedPreferences prefs;

    DeviceStore(Context context) {
        this.context = context.getApplicationContext();
        prefs = this.context.getSharedPreferences("node", Context.MODE_PRIVATE);
    }

    private String defaultDeviceName() {
        String[] candidates = {
            Settings.Global.getString(context.getContentResolver(), Settings.Global.DEVICE_NAME),
            Build.MODEL,
            "Android 节点"
        };
        for (String c : candidates) {
            String s = NodeForm.sanitizeDefaultName(c);
            if (!s.isEmpty()) return s;
        }
        return "Android 节点";
    }

    private static KeyStore store() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        return ks;
    }

    private static SecretKey getOrCreate() throws Exception {
        SecretKey existing = (SecretKey) store().getKey(ALIAS, null);
        if (existing != null) return existing;
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        kg.init(new KeyGenParameterSpec.Builder(ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .build());
        return kg.generateKey();
    }

    boolean isPaired() {
        return prefs.getString("box", null) != null && prefs.getString("iv", null) != null;
    }

    NodeForm readProfile() {
        String gateway = prefs.getString("gateway", "192.168.1.1");
        String name = prefs.getString("name", "");
        if (name == null || name.isEmpty()) name = defaultDeviceName();
        return new NodeForm(name, gateway, "");
    }

    void updateProfile(String newName, String newGateway) throws Exception {
        NodeForm current = read();
        if (current.credential.isEmpty()) {
            throw new IllegalStateException("Not paired");
        }
        save(new NodeForm(newName, newGateway, current.credential));
    }

    void save(NodeForm f) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreate());
        cipher.updateAAD(f.gateway.getBytes(StandardCharsets.US_ASCII));
        byte[] box = cipher.doFinal(f.credential.getBytes(StandardCharsets.US_ASCII));
        prefs.edit().putString("name", f.name).putString("gateway", f.gateway)
            .putString("iv", Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP))
            .putString("box", Base64.encodeToString(box, Base64.NO_WRAP)).apply();
    }

    NodeForm read() throws Exception {
        String gateway = prefs.getString("gateway", "192.168.1.1");
        String name = prefs.getString("name", "");
        if (name == null || name.isEmpty()) name = defaultDeviceName();
        String box = prefs.getString("box", null);
        if (box == null) return new NodeForm(name, gateway, "");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, getOrCreate(),
                new GCMParameterSpec(128, Base64.decode(prefs.getString("iv", ""), Base64.NO_WRAP)));
        cipher.updateAAD(gateway.getBytes(StandardCharsets.US_ASCII));
        byte[] plaintext = cipher.doFinal(Base64.decode(box, Base64.NO_WRAP));
        return new NodeForm(name, gateway, new String(plaintext, StandardCharsets.US_ASCII));
    }

    void clear() throws Exception {
        prefs.edit().clear().apply();
        store().deleteEntry(ALIAS);
    }
}
