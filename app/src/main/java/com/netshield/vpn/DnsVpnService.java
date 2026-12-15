package com.netshield.vpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import androidx.core.app.NotificationCompat;
import androidx.core.app.ServiceCompat;
import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.URL;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;
import javax.net.ssl.HttpsURLConnection;

public class DnsVpnService extends VpnService {

    public static final String ACTION_START = "com.netshield.vpn.START";
    public static final String ACTION_STOP = "com.netshield.vpn.STOP";

    public static final String PROFILE_ADGUARD = "adguard";
    public static final String PROFILE_CLOUDFLARE = "cloudflare";
    public static final String PROFILE_GOOGLE = "google";

    private static final String CHANNEL_ID = "netshield_vpn_channel";
    private static final int NOTIF_ID = 301;

    public static volatile boolean isRunning = false;
    public static volatile long startedAtMs = 0L;
    public static volatile String activeProfileName = "AdGuard DNS";
    public static final AtomicLong queryCount = new AtomicLong(0);

    private ParcelFileDescriptor vpnInterface;
    private Thread tunThread;
    private ExecutorService pool;
    private final Object writeLock = new Object();

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopVpn();
            return START_NOT_STICKY;
        }
        startVpn();
        return START_STICKY;
    }

    private synchronized void startVpn() {
        stopTunnelOnly();
        createNotificationChannel();
        int fgType = Build.VERSION.SDK_INT >= 34 ? ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE : 0;
        ServiceCompat.startForeground(this, NOTIF_ID, buildNotification("Защита активна"), fgType);

        SharedPreferences prefs = getSharedPreferences("netshield_prefs", MODE_PRIVATE);
        String profile = prefs.getString("profile", PROFILE_ADGUARD);
        if (PROFILE_CLOUDFLARE.equals(profile)) activeProfileName = "Cloudflare 1.1.1.1";
        else if (PROFILE_GOOGLE.equals(profile)) activeProfileName = "Google 8.8.8.8";
        else activeProfileName = "AdGuard DNS";

        Builder builder = new Builder()
            .setSession("NetShield VPN")
            .setMtu(1500)
            .addAddress("10.111.222.1", 32)
            .addDnsServer("10.111.222.2")
            .addRoute("10.111.222.2", 32);

        try {
            builder.addDisallowedApplication(getPackageName());
        } catch (Exception ignored) {}

        vpnInterface = builder.establish();
        if (vpnInterface == null) {
            stopSelf();
            return;
        }

        isRunning = true;
        startedAtMs = System.currentTimeMillis();
        queryCount.set(0);
        pool = Executors.newFixedThreadPool(8);

        tunThread = new Thread(() -> runTunnelLoop(profile));
        tunThread.start();
    }

    private void runTunnelLoop(String profile) {
        try {
            FileInputStream in = new FileInputStream(vpnInterface.getFileDescriptor());
            FileOutputStream out = new FileOutputStream(vpnInterface.getFileDescriptor());
            byte[] packet = new byte[32767];

            while (isRunning) {
                int len = in.read(packet);
                if (len <= 0) {
                    if (len < 0) break;
                    continue;
                }
                if (len < 28) continue;
                int version = (packet[0] >> 4) & 0x0F;
                if (version != 4) continue;
                int ihl = (packet[0] & 0x0F) * 4;
                int proto = packet[9] & 0xFF;
                if (proto != 17 || len < ihl + 8) continue;

                int dstPort = ((packet[ihl + 2] & 0xFF) << 8) | (packet[ihl + 3] & 0xFF);
                if (dstPort != 53) continue;

                byte[] copy = new byte[len];
                System.arraycopy(packet, 0, copy, 0, len);
                pool.execute(() -> handleDnsPacket(copy, ihl, out, profile));
            }
        } catch (Exception ignored) {
        }
    }

    private void handleDnsPacket(byte[] reqPacket, int ihl, FileOutputStream out, String profile) {
        int udpLen = ((reqPacket[ihl + 4] & 0xFF) << 8) | (reqPacket[ihl + 5] & 0xFF);
        int dnsOffset = ihl + 8;
        int dnsLen = Math.min(udpLen - 8, reqPacket.length - dnsOffset);
        if (dnsLen <= 0) return;

        byte[] dnsQuery = new byte[dnsLen];
        System.arraycopy(reqPacket, dnsOffset, dnsQuery, 0, dnsLen);
        queryCount.incrementAndGet();

        byte[] dnsResp = resolveDns(dnsQuery, profile);
        if (dnsResp == null || dnsResp.length == 0) return;

        byte[] respPacket = buildUdpIpv4Response(reqPacket, ihl, dnsResp);
        synchronized (writeLock) {
            try {
                out.write(respPacket);
            } catch (Exception ignored) {}
        }
    }

    private byte[] resolveDns(byte[] query, String profile) {
        if (PROFILE_CLOUDFLARE.equals(profile)) {
            byte[] r = queryDoH("https://1.1.1.1/dns-query", query);
            if (r != null) return r;
            return queryUdp("1.1.1.1", query);
        } else if (PROFILE_GOOGLE.equals(profile)) {
            byte[] r = queryDoH("https://8.8.8.8/dns-query", query);
            if (r != null) return r;
            return queryUdp("8.8.8.8", query);
        } else {
            byte[] r = queryDoH("https://94.140.14.14/dns-query", query);
            if (r != null) return r;
            return queryUdp("94.140.14.14", query);
        }
    }

    private byte[] queryDoH(String urlStr, byte[] query) {
        HttpsURLConnection conn = null;
        try {
            conn = (HttpsURLConnection) new URL(urlStr).openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(3500);
            conn.setReadTimeout(3500);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/dns-message");
            conn.setRequestProperty("Accept", "application/dns-message");
            try (OutputStream os = conn.getOutputStream()) {
                os.write(query);
            }
            if (conn.getResponseCode() != 200) return null;
            try (InputStream is = conn.getInputStream(); ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
                byte[] buf = new byte[4096];
                int n;
                while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
                return bos.toByteArray();
            }
        } catch (Exception e) {
            return null;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private byte[] queryUdp(String serverIp, byte[] query) {
        try (DatagramSocket sock = new DatagramSocket()) {
            protect(sock);
            sock.setSoTimeout(3500);
            InetAddress addr = InetAddress.getByName(serverIp);
            sock.send(new DatagramPacket(query, query.length, addr, 53));
            byte[] buf = new byte[4096];
            DatagramPacket resp = new DatagramPacket(buf, buf.length);
            sock.receive(resp);
            byte[] out = new byte[resp.getLength()];
            System.arraycopy(buf, 0, out, 0, resp.getLength());
            return out;
        } catch (Exception e) {
            return null;
        }
    }

    private byte[] buildUdpIpv4Response(byte[] req, int ihl, byte[] dnsResp) {
        int totalLen = 20 + 8 + dnsResp.length;
        byte[] p = new byte[totalLen];

        p[0] = 0x45;
        p[1] = 0x00;
        p[2] = (byte) ((totalLen >> 8) & 0xFF);
        p[3] = (byte) (totalLen & 0xFF);
        p[4] = 0; p[5] = 1;
        p[6] = 0x40; p[7] = 0;
        p[8] = 64;
        p[9] = 17;
        p[10] = 0; p[11] = 0;

        // Swap src and dst IPs
        System.arraycopy(req, 16, p, 12, 4);
        System.arraycopy(req, 12, p, 16, 4);

        // IPv4 header checksum
        int sum = 0;
        for (int i = 0; i < 20; i += 2) {
            sum += ((p[i] & 0xFF) << 8) | (p[i + 1] & 0xFF);
        }
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        int cksum = ~sum & 0xFFFF;
        p[10] = (byte) ((cksum >> 8) & 0xFF);
        p[11] = (byte) (cksum & 0xFF);

        // UDP header: swap ports
        p[20] = req[ihl + 2];
        p[21] = req[ihl + 3];
        p[22] = req[ihl];
        p[23] = req[ihl + 1];
        int udpLen = 8 + dnsResp.length;
        p[24] = (byte) ((udpLen >> 8) & 0xFF);
        p[25] = (byte) (udpLen & 0xFF);
        p[26] = 0;
        p[27] = 0;

        System.arraycopy(dnsResp, 0, p, 28, dnsResp.length);
        return p;
    }

    private synchronized void stopTunnelOnly() {
        isRunning = false;
        if (pool != null) {
            pool.shutdownNow();
            pool = null;
        }
        try { if (vpnInterface != null) vpnInterface.close(); } catch (Exception ignored) {}
        vpnInterface = null;
    }

    private void stopVpn() {
        stopTunnelOnly();
        startedAtMs = 0L;
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        stopTunnelOnly();
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(CHANNEL_ID, "NetShield VPN", NotificationManager.IMPORTANCE_LOW);
            getSystemService(NotificationManager.class).createNotificationChannel(ch);
        }
    }

    private Notification buildNotification(String text) {
        PendingIntent openApp = PendingIntent.getActivity(
            this, 0, new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE
        );
        return new NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("NetShield VPN")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(openApp)
            .setOngoing(true)
            .build();
    }
}
