package com.netshield.vpn;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.RadioGroup;
import android.widget.TextView;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;
import java.util.Locale;

public class MainActivity extends AppCompatActivity {

    private static final String PREFS = "netshield_prefs";

    private FrameLayout powerRing;
    private LinearLayout btnPower;
    private TextView tvPowerLabel;
    private TextView tvSubtitle;
    private TextView tvBadge;
    private TextView tvTimer;
    private TextView tvQueries;
    private RadioGroup rgProfile;

    private final Handler uiHandler = new Handler(Looper.getMainLooper());
    private final Runnable ticker = new Runnable() {
        @Override
        public void run() {
            refreshUi();
            uiHandler.postDelayed(this, 1000);
        }
    };

    private final ActivityResultLauncher<Intent> vpnLauncher =
        registerForActivityResult(new ActivityResultContracts.StartActivityForResult(), result -> {
            if (result.getResultCode() == Activity.RESULT_OK) {
                startVpnService();
            }
        });

    private final ActivityResultLauncher<String> notifLauncher =
        registerForActivityResult(new ActivityResultContracts.RequestPermission(), granted -> {});

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        powerRing = findViewById(R.id.powerRing);
        btnPower = findViewById(R.id.btnPower);
        tvPowerLabel = findViewById(R.id.tvPowerLabel);
        tvSubtitle = findViewById(R.id.tvSubtitle);
        tvBadge = findViewById(R.id.tvBadge);
        tvTimer = findViewById(R.id.tvTimer);
        tvQueries = findViewById(R.id.tvQueries);
        rgProfile = findViewById(R.id.rgProfile);

        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS);
        }

        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        String profile = prefs.getString("profile", DnsVpnService.PROFILE_ADGUARD);
        if (DnsVpnService.PROFILE_CLOUDFLARE.equals(profile)) rgProfile.check(R.id.rbCloudflare);
        else if (DnsVpnService.PROFILE_GOOGLE.equals(profile)) rgProfile.check(R.id.rbGoogle);
        else rgProfile.check(R.id.rbAdguard);

        rgProfile.setOnCheckedChangeListener((group, checkedId) -> {
            String p = DnsVpnService.PROFILE_ADGUARD;
            if (checkedId == R.id.rbCloudflare) p = DnsVpnService.PROFILE_CLOUDFLARE;
            else if (checkedId == R.id.rbGoogle) p = DnsVpnService.PROFILE_GOOGLE;
            prefs.edit().putString("profile", p).apply();

            if (DnsVpnService.isRunning) {
                startVpnService();
            }
        });

        btnPower.setOnClickListener(v -> {
            if (DnsVpnService.isRunning) {
                Intent stop = new Intent(this, DnsVpnService.class).setAction(DnsVpnService.ACTION_STOP);
                startService(stop);
            } else {
                Intent prep = VpnService.prepare(this);
                if (prep != null) {
                    vpnLauncher.launch(prep);
                } else {
                    startVpnService();
                }
            }
        });
    }

    private void startVpnService() {
        Intent intent = new Intent(this, DnsVpnService.class).setAction(DnsVpnService.ACTION_START);
        ContextCompat.startForegroundService(this, intent);
        uiHandler.postDelayed(this::refreshUi, 250);
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshUi();
        uiHandler.post(ticker);
    }

    @Override
    protected void onPause() {
        super.onPause();
        uiHandler.removeCallbacks(ticker);
    }

    private void refreshUi() {
        boolean on = DnsVpnService.isRunning;
        powerRing.setBackgroundResource(on ? R.drawable.bg_ring_glow_on : R.drawable.bg_ring_glow_off);
        btnPower.setBackgroundResource(on ? R.drawable.bg_power_on : R.drawable.bg_power_off);
        tvPowerLabel.setText(on ? "ОТКЛЮЧИТЬ" : "ПОДКЛЮЧИТЬ");
        tvPowerLabel.setTextColor(on ? 0xFF05070B : 0xFFE5E7EB);
        tvBadge.setText(on ? "ЗАЩИЩЕНО" : "OFFLINE");
        tvBadge.setTextColor(on ? 0xFF10B981 : 0xFF9CA3AF);
        tvSubtitle.setText(on ? "Активен: " + DnsVpnService.activeProfileName : "Защита отключена");
        tvSubtitle.setTextColor(on ? 0xFF10B981 : 0xFF9CA3AF);

        tvQueries.setText(String.valueOf(DnsVpnService.queryCount.get()));
        if (on && DnsVpnService.startedAtMs > 0) {
            long sec = Math.max(0L, (System.currentTimeMillis() - DnsVpnService.startedAtMs) / 1000L);
            long h = sec / 3600;
            long m = (sec % 3600) / 60;
            long s = sec % 60;
            tvTimer.setText(String.format(Locale.US, "%02d:%02d:%02d", h, m, s));
        } else {
            tvTimer.setText("00:00:00");
        }
    }
}
