package com.tvremote.app;

import com.getcapacitor.*;
import com.getcapacitor.annotation.CapacitorPlugin;
import android.content.Context;
import android.net.nsd.NsdManager;
import android.net.nsd.NsdServiceInfo;
import android.os.Handler;
import android.os.Looper;
import java.io.*;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.*;
import java.security.interfaces.RSAPublicKey;
import java.util.*;
import java.util.concurrent.*;
import javax.net.ssl.*;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

// Протокол Android TV Remote v2: сопряжение на порту 6467, управление на 6466.
@CapacitorPlugin(name = "TvRemote")
public class TvRemotePlugin extends Plugin {
  ExecutorService ex = Executors.newSingleThreadExecutor();
  SSLSocket pair, remote;
  KeyStore ks;
  X509Certificate serverCert;
  static final char[] PW = "tv".toCharArray();

  // ---- protobuf-хелперы ----
  static byte[] cat(byte[]... a) { ByteArrayOutputStream o = new ByteArrayOutputStream(); for (byte[] x : a) o.write(x, 0, x.length); return o.toByteArray(); }
  static byte[] vr(long v) { ByteArrayOutputStream o = new ByteArrayOutputStream(); while (v >= 0x80) { o.write((int) (v & 0x7f) | 0x80); v >>>= 7; } o.write((int) v); return o.toByteArray(); }
  static byte[] vi(int f, long v) { return cat(vr(f << 3), vr(v)); }
  static byte[] by(int f, byte[] b) { return cat(vr(f << 3 | 2), vr(b.length), b); }
  static byte[] st(int f, String s) { return by(f, s.getBytes()); }
  static byte[] outer(int f, byte[] p) { return cat(vi(1, 2), vi(2, 200), by(f, p)); }

  static void send(SSLSocket s, byte[] p) throws IOException {
    synchronized (s) { OutputStream o = s.getOutputStream(); o.write(cat(vr(p.length), p)); o.flush(); }
  }
  static byte[] rd(SSLSocket s) throws IOException {
    InputStream in = s.getInputStream(); int len = 0, sh = 0, b;
    do { b = in.read(); if (b < 0) throw new EOFException("ТВ закрыл соединение"); len |= (b & 0x7f) << sh; sh += 7; } while ((b & 0x80) != 0);
    byte[] m = new byte[len]; new DataInputStream(in).readFully(m); return m;
  }
  static byte[] strip(BigInteger n) { byte[] b = n.toByteArray(); return b[0] == 0 ? Arrays.copyOfRange(b, 1, b.length) : b; }
  static byte[] hex(String h) { byte[] r = new byte[h.length() / 2]; for (int i = 0; i < r.length; i++) r[i] = (byte) Integer.parseInt(h.substring(2 * i, 2 * i + 2), 16); return r; }

  // ---- TLS с собственным клиентским сертификатом ----
  SSLSocket open(String ip, int port) throws Exception {
    File f = new File(getContext().getFilesDir(), "id.p12");
    ks = KeyStore.getInstance("PKCS12");
    if (f.exists()) { try (FileInputStream i = new FileInputStream(f)) { ks.load(i, PW); } }
    else {
      ks.load(null, null);
      KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048);
      KeyPair kp = g.generateKeyPair();
      X500Name n = new X500Name("CN=atvremote");
      Date from = new Date(System.currentTimeMillis() - 86400000L), to = new Date(from.getTime() + 3650L * 86400000L);
      X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(n, BigInteger.ONE, from, to, n, kp.getPublic());
      X509Certificate c = new JcaX509CertificateConverter().getCertificate(b.build(new JcaContentSignerBuilder("SHA256withRSA").build(kp.getPrivate())));
      ks.setKeyEntry("k", kp.getPrivate(), PW, new java.security.cert.Certificate[]{c});
      try (FileOutputStream o = new FileOutputStream(f)) { ks.store(o, PW); }
    }
    KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
    kmf.init(ks, PW);
    SSLContext ctx = SSLContext.getInstance("TLS");
    ctx.init(kmf.getKeyManagers(), new TrustManager[]{new X509TrustManager() {
      public void checkClientTrusted(X509Certificate[] c, String a) {}
      public void checkServerTrusted(X509Certificate[] c, String a) {}
      public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    }}, null);
    SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket();
    s.connect(new java.net.InetSocketAddress(ip, port), 6000);
    s.startHandshake();
    return s;
  }

  // ---- сопряжение ----
  @PluginMethod public void pairStart(PluginCall call) {
    String ip = call.getString("ip");
    ex.execute(() -> { try {
      if (pair != null) try { pair.close(); } catch (Exception e) {}
      pair = open(ip, 6467);
      serverCert = (X509Certificate) pair.getSession().getPeerCertificates()[0];
      send(pair, outer(10, cat(st(1, "atvremote"), st(2, "Phone")))); rd(pair);
      byte[] enc = cat(vi(1, 3), vi(2, 6));              // HEX, 6 символов
      send(pair, outer(20, cat(by(1, enc), vi(3, 1)))); rd(pair);
      send(pair, outer(30, cat(by(1, enc), vi(2, 1)))); rd(pair);  // после этого ТВ показывает код
      call.resolve();
    } catch (Exception e) { call.reject(String.valueOf(e)); } });
  }

  @PluginMethod public void pairFinish(PluginCall call) {
    String code = call.getString("code", "").toUpperCase();
    ex.execute(() -> { try {
      RSAPublicKey c = (RSAPublicKey) ks.getCertificate("k").getPublicKey();
      RSAPublicKey s = (RSAPublicKey) serverCert.getPublicKey();
      MessageDigest md = MessageDigest.getInstance("SHA-256");
      md.update(strip(c.getModulus())); md.update(strip(c.getPublicExponent()));
      md.update(strip(s.getModulus())); md.update(strip(s.getPublicExponent()));
      md.update(hex(code.substring(2)));
      send(pair, outer(40, by(1, md.digest())));
      byte[] r = rd(pair);
      pair.close();
      call.resolve();
    } catch (Exception e) { call.reject(String.valueOf(e)); } });
  }

  // ---- управление ----
  @PluginMethod public void connect(PluginCall call) {
    String ip = call.getString("ip");
    ex.execute(() -> { try {
      if (remote != null) try { remote.close(); } catch (Exception e) {}
      final SSLSocket s = open(ip, 6466); remote = s;
      new Thread(() -> { try { while (true) {
        byte[] m = rd(s);
        if (m[0] == 0x0A) { // RemoteConfigure от ТВ -> отвечаем своим
          byte[] dev = cat(st(1, "Phone"), st(2, "Android"), vi(3, 1), st(4, "1"), st(5, "androidtv-remote"), st(6, "1.0.0"));
          send(s, by(1, cat(vi(1, 622), by(2, dev))));
        } else if (m[0] == 0x12) { send(s, by(2, vi(1, 622))); }   // SetActive
        else if (m[0] == 0x42) {                                    // Ping -> Pong
          int i = 1; while ((m[i] & 0x80) != 0) i++; i++;
          send(s, by(9, Arrays.copyOfRange(m, i, m.length)));
        }
      } } catch (Exception e) { notifyListeners("closed", new JSObject()); } }).start();
      call.resolve();
    } catch (Exception e) { call.reject(String.valueOf(e)); } });
  }

  @PluginMethod public void key(PluginCall call) {
    int code = call.getInt("code", 0);
    ex.execute(() -> { try {
      if (remote == null) throw new IOException("Нет подключения");
      send(remote, by(10, cat(vi(1, code), vi(2, 3))));   // 3 = короткое нажатие
      call.resolve();
    } catch (Exception e) { call.reject(String.valueOf(e)); } });
  }

  // ---- автопоиск ТВ (mDNS _androidtvremote2._tcp) ----
  @PluginMethod public void discover(PluginCall call) {
    NsdManager nsd = (NsdManager) getContext().getSystemService(Context.NSD_SERVICE);
    List<NsdServiceInfo> found = Collections.synchronizedList(new ArrayList<>());
    NsdManager.DiscoveryListener dl = new NsdManager.DiscoveryListener() {
      public void onServiceFound(NsdServiceInfo i) { found.add(i); }
      public void onServiceLost(NsdServiceInfo i) {}
      public void onDiscoveryStarted(String t) {}
      public void onDiscoveryStopped(String t) {}
      public void onStartDiscoveryFailed(String t, int e) { call.reject("Поиск не запустился: " + e); }
      public void onStopDiscoveryFailed(String t, int e) {}
    };
    nsd.discoverServices("_androidtvremote2._tcp", NsdManager.PROTOCOL_DNS_SD, dl);
    new Handler(Looper.getMainLooper()).postDelayed(() -> {
      try { nsd.stopServiceDiscovery(dl); } catch (Exception e) {}
      ex.execute(() -> {
        JSArray out = new JSArray(); Set<String> seen = new HashSet<>();
        for (NsdServiceInfo i : new ArrayList<>(found)) {
          try {
            CountDownLatch l = new CountDownLatch(1); final NsdServiceInfo[] r = new NsdServiceInfo[1];
            nsd.resolveService(i, new NsdManager.ResolveListener() {
              public void onResolveFailed(NsdServiceInfo x, int e) { l.countDown(); }
              public void onServiceResolved(NsdServiceInfo x) { r[0] = x; l.countDown(); }
            });
            l.await(3, TimeUnit.SECONDS);
            if (r[0] != null && r[0].getHost() != null && seen.add(r[0].getHost().getHostAddress())) {
              JSObject o = new JSObject(); o.put("name", r[0].getServiceName()); o.put("ip", r[0].getHost().getHostAddress()); out.put(o);
            }
          } catch (Exception e) {}
        }
        JSObject res = new JSObject(); res.put("tvs", out); call.resolve(res);
      });
    }, 4000);
  }
}
