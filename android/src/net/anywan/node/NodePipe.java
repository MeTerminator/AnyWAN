package net.anywan.node;

import java.io.BufferedReader;
import java.io.Closeable;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * The native process receives only a fixed subcommand via su. All form data and
 * switch commands ("use" / "wan") are written into its stdin. Closing that pipe
 * asks it to release the tunnel and leave gracefully.
 */
final class NodePipe implements Closeable {
    private Process child;
    private OutputStream stdin;
    private volatile boolean closing;

    static ProcessBuilder root(String nativePath) {
        String quoted = "'" + nativePath.replace("'", "'\\''") + "'";
        return new ProcessBuilder("su", "-c", "exec " + quoted + " node");
    }

    int run(ProcessBuilder command, String config, Consumer<String> listener) throws Exception {
        if (config.indexOf('\n') != -1) throw new IOException("Expected a single JSON line");
        Process p;
        OutputStream out;
        synchronized (this) {
            if (closing) return -1;
            child = p = command.redirectErrorStream(true).start();
            stdin = out = p.getOutputStream();
        }
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                p.getInputStream(), StandardCharsets.UTF_8))) {
            out.write((config + "\n").getBytes(StandardCharsets.UTF_8));
            out.flush();
            for (String line; (line = reader.readLine()) != null; )
                if (!closing && line.startsWith("{")) listener.accept(line);
            if (!p.waitFor(5, TimeUnit.SECONDS)) throw new IOException("Agent stopped responding");
            return p.exitValue();
        } finally {
            close();
        }
    }

    synchronized boolean send(String line) {
        if (closing || stdin == null || line == null || line.indexOf('\n') != -1) return false;
        try {
            stdin.write((line + "\n").getBytes(StandardCharsets.UTF_8));
            stdin.flush();
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    public synchronized void close() {
        if (closing) return;
        closing = true;
        OutputStream out = stdin;
        stdin = null;
        if (out != null) {
            try { out.close(); } catch (IOException ignored) { }
        }
        Process process = child;
        if (process == null) return;
        if (process.isAlive()) {
            new Thread(() -> {
                try {
                    if (!process.waitFor(12, TimeUnit.SECONDS)) process.destroy();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }, "anywan-stop").start();
        }
    }
}
