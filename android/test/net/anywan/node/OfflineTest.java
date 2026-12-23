package net.anywan.node;

import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.List;

public final class OfflineTest {
    static final String KEY = "A".repeat(43) + "." + "_".repeat(43);
    static int checks;

    static void check(boolean pass, String title) {
        if (!pass) throw new AssertionError(title);
        checks++;
    }

    static boolean valid(String name, String ip, String key) {
        return new NodeForm(name, ip, key).valid();
    }

    public static void main(String[] args) throws Exception {
        String lan = "192.168.1.1";
        String name = "备用手机 · 5G";
        check(valid(name, lan, KEY), "valid form");
        check(valid("📱".repeat(32), lan, KEY), "32 Unicode code points");
        check(valid(name, "10.1.2.3", " \n"+KEY+"\t"), "whitespace");
        check(valid(name, "172.31.255.254", KEY), "private address");
        for (String n : new String[] {"", " 　", "\t", "a\nb", "📱".repeat(33), "a\u200db"})
            check(!valid(n, lan, KEY), "reject empty, hidden and long names");
        for (String ip : new String[] {"0.0.0.0", "172.32.0.1", "172.15.255.255", "224.0.0.1",
                "http://router.local", "127.0.0.1", "169.254.1.50", "192.168.999.0", "192.168.1.01", "192.168.1.4:443"})
            check(!valid(name, ip, KEY), "reject unsupported gateway");
        for (String key : new String[] {"", KEY + "x", KEY.substring(2), KEY.replace('.', '/'), KEY.replace('A', '=')})
            check(!valid(name, lan, key), "reject malformed credentials");
        check(NodeForm.sanitizeDefaultName("Android Phone").equals("Android Phone"), "default device name");
        check(NodeForm.sanitizeDefaultName("  My\u0000\nPhone\tPro  ").equals("My Phone Pro"), "strip control chars and collapse whitespace");
        check(NodeForm.sanitizeDefaultName("📱".repeat(40)).codePointCount(0, NodeForm.sanitizeDefaultName("📱".repeat(40)).length()) == 32, "truncate default name to 32 code points");
        check(NodeForm.sanitizeDefaultName("路由器 WAN").isEmpty(), "reject reserved default name");
        check(NodeForm.sanitizeDefaultName("路由器wan").isEmpty(), "reject reserved default name case-insensitive");
        check(NodeForm.formatBytes(0).equals("0 B"), "format 0 B");
        check(NodeForm.formatBytes(512).equals("512 B"), "format bytes");
        check(NodeForm.formatBytes(1536).equals("1.5 KB"), "format KB");
        check(NodeForm.formatBytes(200 * 1024).equals("200 KB"), "format large KB");
        check(NodeForm.formatBytes(5 * 1024 * 1024 + 256 * 1024).equals("5.25 MB"), "format small MB");
        check(NodeForm.formatBytes(38 * 1024 * 1024 + 410 * 1024).equals("38.4 MB"), "format large MB");
        check(NodeForm.formatBytes(1288490188L).equals("1.20 GB"), "format GB");
        check(NodeForm.formatSpeed(2048).equals("2.0 KB/s"), "format speed");
        NodeForm profileOnly = new NodeForm("My Phone", "192.168.1.1", "");
        check(profileOnly.nameError() == null && profileOnly.gatewayError() == null && profileOnly.credentialError() != null, "profile validation independent of credential");
        byte[] first = {10, 0, 0, 1}, second = {10, 0, 0, (byte) 135};
        check(NodeForm.sameLan(first, second, 24), "same Wi-Fi subnet");
        check(!NodeForm.sameLan(first, second, 25), "different subnet");
        check(!NodeForm.sameLan(first, first, 24), "own address");
        check(!NodeForm.sameLan(first, second, 0), "no catch-all routes");
        List<String> cmd = NodePipe.root("/data/example/path").command();
        check(cmd.equals(List.of("su", "-c", "exec '/data/example/path' node")), "no secret or switch arguments");
        // Use an ordinary shell subprocess for stdin, status and close testing. No su or internet.
        NodePipe pipe = new NodePipe();
        String config = "{\"name\":\"备用手机\",\"credential\":\"$(exit 42)\"}";
        AtomicReference<String> copy = new AtomicReference<>();
        CountDownLatch line = new CountDownLatch(1);
        CountDownLatch cmd1 = new CountDownLatch(1);
        CountDownLatch cmd2 = new CountDownLatch(1);
        ProcessBuilder echo = new ProcessBuilder("sh", "-c",
            "IFS= read -r cfg || exit 23; echo diagnostic >&2; printf '%s\\n' \"$cfg\"; " +
            "IFS= read -r c1 || exit 24; printf '%s\\n' \"{\\\"got\\\":\\\"$c1\\\"}\"; " +
            "IFS= read -r c2 || exit 25; printf '%s\\n' \"{\\\"got\\\":\\\"$c2\\\"}\"; " +
            "if read next; then exit 26; fi; exit 0");
        ExecutorService executor = Executors.newSingleThreadExecutor();
        ExecutorService cmdExecutor = Executors.newSingleThreadExecutor();
        try {
            Future<Integer> end = executor.submit(() -> pipe.run(echo, config, text -> {
                if (copy.get() == null) { copy.set(text); line.countDown(); }
                else if (text.equals("{\"got\":\"use\"}")) cmd1.countDown();
                else if (text.equals("{\"got\":\"wan\"}")) cmd2.countDown();
            }));
            check(line.await(4, TimeUnit.SECONDS), "read status");
            check(config.equals(copy.get()), "stdin literal and stderr ignored");
            check(!end.isDone(), "stdin remains open");
            // Regression: send commands on a separate executor while worker is blocked in pipe.run()
            check(cmdExecutor.submit(() -> pipe.send("use")).get(2, TimeUnit.SECONDS), "send use command");
            check(cmd1.await(3, TimeUnit.SECONDS), "received use command");
            check(cmdExecutor.submit(() -> pipe.send("wan")).get(2, TimeUnit.SECONDS), "send wan command");
            check(cmd2.await(3, TimeUnit.SECONDS), "received wan command");
            pipe.close();
            check(end.get(3, TimeUnit.SECONDS) == 0, "stop sends EOF");
            check(!pipe.send("use"), "send after close returns false");
            NodePipe cancelled = new NodePipe();
            cancelled.close();
            check(cancelled.run(echo, config, text -> {}) == -1, "no stale worker launch");
        } finally {
            pipe.close();
            cmdExecutor.shutdownNow();
            executor.shutdownNow();
        }
        System.out.println("Android offline checks passed: " + checks);
    }
}
