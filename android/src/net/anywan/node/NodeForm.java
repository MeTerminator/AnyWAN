package net.anywan.node;

/** Validation shared by the activity and service. No platform-dependent DNS lookups. */
final class NodeForm {
    final String name, gateway, credential;

    NodeForm(String name, String gateway, String credential) {
        this.name = trim(name);
        this.gateway = trim(gateway);
        this.credential = trim(credential);
    }

    private static String trim(String text) {
        if (text == null) return "";
        int a = 0, b = text.length();
        while (a < b && space(text.charAt(a))) a++;
        while (b > a && space(text.charAt(b-1))) b--;
        return text.substring(a, b);
    }

    private static boolean space(char c) {
        return Character.isWhitespace(c) || Character.isSpaceChar(c);
    }

    String nameError() {
        if (name.isEmpty()) return "请输入设备名，方便在 OpenWrt 上识别";
        if (name.codePointCount(0, name.length()) > 32) return "请使用 1 到 32 个字符";
        if (!name.matches("[\\p{L}\\p{N}\\p{P}\\p{S}\\p{M} ]+")) return "请使用可显示的文字、数字或符号";
        return null;
    }

    String gatewayError() {
        String error = "请填写路由器的局域网 IPv4 地址";
        String[] octets = gateway.split("\\.", -1);
        if (octets.length != 4) return error;
        for (int i = 0; i < octets.length; i++) {
            if (!octets[i].matches("0|[1-9][0-9]{0,2}")) return error;
            int n = Integer.parseInt(octets[i]);
            if (n > 255 || i == 0 && (n == 0 || n == 127 || n > 223)) return error;
        }
        int a = Integer.parseInt(octets[0]), b = Integer.parseInt(octets[1]);
        if (a != 10 && !(a == 192 && b == 168) && !(a == 172 && b >= 16 && b <= 31)) return error;
        return null;
    }

    String credentialError() {
        return credential.matches("[A-Za-z0-9_-]{43}\\.[A-Za-z0-9_-]{43}") ? null :
            "请粘贴后台生成的完整配对凭据";
    }

    static String sanitizeDefaultName(String raw) {
        if (raw == null) return "";
        StringBuilder sb = new StringBuilder();
        int count = 0;
        for (int i = 0; i < raw.length() && count < 32; ) {
            int cp = raw.codePointAt(i);
            i += Character.charCount(cp);
            if (cp == ' ' || Character.isSpaceChar(cp) || cp == '\t' || cp == '\n' || cp == '\r') {
                if (sb.length() > 0 && sb.charAt(sb.length() - 1) != ' ') {
                    sb.append(' ');
                    count++;
                }
                continue;
            }
            String ch = new String(Character.toChars(cp));
            if (ch.matches("[\\p{L}\\p{N}\\p{P}\\p{S}\\p{M}]")) {
                sb.append(ch);
                count++;
            }
        }
        String s = trim(sb.toString());
        if (s.isEmpty()) return "";
        String compact = s.replaceAll("\\s+", "");
        if (compact.equalsIgnoreCase("路由器WAN")) return "";
        return s;
    }

    static boolean sameLan(byte[] host, byte[] peer, int prefix) {
        if (host.length != 4 || peer.length != 4 || prefix <= 0 || prefix > 32) return false;
        int diff = 0;
        for (int i = 0; i < 4; i++)
            diff = (diff << 8) | ((host[i] ^ peer[i]) & 255);
        return diff != 0 && (diff >>> (32 - prefix)) == 0;
    }

    static String formatSpeed(long bps) {
        return formatBytes(bps) + "/s";
    }

    static String formatBytes(long bytes) {
        if (bytes < 0) bytes = 0;
        if (bytes < 1024) return bytes + " B";
        double kb = bytes / 1024.0;
        if (kb < 1024) return String.format(java.util.Locale.US, kb < 100 ? "%.1f KB" : "%.0f KB", kb);
        double mb = kb / 1024.0;
        if (mb < 1024) return String.format(java.util.Locale.US, mb < 10 ? "%.2f MB" : "%.1f MB", mb);
        double gb = mb / 1024.0;
        return String.format(java.util.Locale.US, "%.2f GB", gb);
    }

    boolean valid() {
        return nameError() == null && gatewayError() == null && credentialError() == null;
    }
}
