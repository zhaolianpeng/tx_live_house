package com.liveplatform.app;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.view.KeyEvent;
import android.view.ViewGroup;
import android.webkit.PermissionRequest;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import java.util.ArrayList;

/**
 * 合规一对一音视频平台的 Android 容器。
 * 仅承载已部署的 Web 应用，业务与合规逻辑全部由服务端网关执行，客户端不另设业务分支。
 * 「启动端」只是 WebView 的初始路由：真正的角色权限由 JWT + 网关 + 领域服务判定，
 * 普通用户切到主播端也无法开播（服务端返回 403）。
 */
public class MainActivity extends Activity {
    private static final String PREF_NAME = "liveplatform";
    private static final String KEY_SERVER = "server_url";
    private static final String KEY_ROLE = "role_entry";
    private static final int REQ_MEDIA_PERMS = 1001;

    private static final String[] ROLE_VALUES = {"auto", "user", "host"};

    private WebView web;
    private SharedPreferences prefs;
    private Button roleButton;
    private String serverUrl = "";
    private String roleEntry = "auto";
    private boolean errorDialogShown = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        prefs = getSharedPreferences(PREF_NAME, MODE_PRIVATE);
        roleEntry = prefs.getString(KEY_ROLE, "auto");
        buildUi();
        updateRoleButton();
        requestMediaPermissions();
        serverUrl = prefs.getString(KEY_SERVER, "");
        if (serverUrl.isEmpty()) {
            showServerDialog(true);
        } else {
            loadApp();
        }
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.parseColor("#0D1217"));

        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setBackgroundColor(Color.parseColor("#131A21"));
        bar.setPadding(24, 16, 16, 16);

        TextView title = new TextView(this);
        title.setText(getString(R.string.app_name) + " · 合规音视频服务");
        title.setTextColor(Color.parseColor("#E7EEF5"));
        title.setTextSize(15f);
        title.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        roleButton = makeBarButton("端：自动");
        roleButton.setOnClickListener(v -> showRoleDialog());
        Button refresh = makeBarButton("刷新");
        refresh.setOnClickListener(v -> web.reload());
        Button settings = makeBarButton("服务器");
        settings.setOnClickListener(v -> showServerDialog(false));

        bar.addView(title);
        bar.addView(roleButton);
        bar.addView(refresh);
        bar.addView(settings);
        root.addView(bar, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        web = new WebView(this);
        configureWebView();
        root.addView(web, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        TextView foot = new TextView(this);
        foot.setText(getString(R.string.compliance_hint));
        foot.setTextColor(Color.parseColor("#6C7B8A"));
        foot.setTextSize(11f);
        foot.setGravity(Gravity.CENTER);
        foot.setBackgroundColor(Color.parseColor("#131A21"));
        foot.setPadding(12, 10, 12, 10);
        root.addView(foot, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        setContentView(root);
    }

    private Button makeBarButton(String text) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextColor(Color.parseColor("#35C9A3"));
        b.setTextSize(12f);
        b.setBackgroundColor(Color.TRANSPARENT);
        b.setPadding(10, 0, 10, 0);
        return b;
    }

    /** 启动端选择：仅决定 WebView 初始路由，不构成任何越权能力。 */
    private void showRoleDialog() {
        final CharSequence[] labels = {"自动（按登录角色）", "用户端工作台", "主播端工作台"};
        int checked = 0;
        for (int i = 0; i < ROLE_VALUES.length; i++) {
            if (ROLE_VALUES[i].equals(roleEntry)) {
                checked = i;
            }
        }
        new AlertDialog.Builder(this)
                .setTitle("启动端")
                .setMessage("仅决定打开哪个工作台入口。角色以登录账号为准，服务端会强制校验："
                        + "用户端不能开播、不能替主播接麦；主播端不能付费邀请；"
                        + "连麦后是否开启本地摄像头由用户本人选择。")
                .setSingleChoiceItems(labels, checked, (dialog, which) -> {
                    roleEntry = ROLE_VALUES[which];
                    prefs.edit().putString(KEY_ROLE, roleEntry).apply();
                    updateRoleButton();
                    dialog.dismiss();
                    loadApp();
                })
                .setNegativeButton("取消", null)
                .show();
    }

    private void updateRoleButton() {
        if (roleButton == null) {
            return;
        }
        String label = "auto".equals(roleEntry) ? "自动"
                : "user".equals(roleEntry) ? "用户端" : "主播端";
        roleButton.setText("端：" + label);
    }

    private void configureWebView() {
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);          // 前端 localStorage 保存登录凭证
        s.setDatabaseEnabled(true);
        s.setMediaPlaybackRequiresUserGesture(false);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);
        s.setCacheMode(WebSettings.LOAD_DEFAULT);
        s.setSupportZoom(false);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        s.setUserAgentString(s.getUserAgentString() + " LivePlatformAndroid/1.0");
        WebView.setWebContentsDebuggingEnabled(false);

        web.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return false;
            }

            @Override
            public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                if (request.isForMainFrame()) {
                    showConnectionError(error.getDescription().toString());
                }
            }
        });

        web.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onPermissionRequest(final PermissionRequest request) {
                runOnUiThread(() -> grantMediaOnly(request));
            }
        });
    }

    /** 最小权限原则：只授予摄像头/麦克风，其余请求一律拒绝。 */
    private void grantMediaOnly(PermissionRequest request) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M
                && (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED
                || checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED)) {
            request.deny();
            Toast.makeText(this, "需要摄像头与麦克风权限才能开启连线", Toast.LENGTH_SHORT).show();
            return;
        }
        ArrayList<String> allowed = new ArrayList<>();
        for (String res : request.getResources()) {
            if (PermissionRequest.RESOURCE_VIDEO_CAPTURE.equals(res)
                    || PermissionRequest.RESOURCE_AUDIO_CAPTURE.equals(res)) {
                allowed.add(res);
            }
        }
        if (allowed.isEmpty()) {
            request.deny();
            return;
        }
        request.grant(allowed.toArray(new String[0]));
    }

    private void requestMediaPermissions() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M
                && (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED
                || checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED)) {
            requestPermissions(new String[]{
                    Manifest.permission.CAMERA, Manifest.permission.RECORD_AUDIO
            }, REQ_MEDIA_PERMS);
        }
    }

    private void showServerDialog(final boolean firstRun) {
        final EditText input = new EditText(this);
        input.setInputType(InputType.TYPE_TEXT_VARIATION_URI);
        input.setHint("http://192.168.1.10:18080");
        input.setText(serverUrl.isEmpty() ? getString(R.string.default_server_url) : serverUrl);
        input.setSelection(input.getText().length());
        input.setPadding(24, 16, 24, 16);

        AlertDialog.Builder builder = new AlertDialog.Builder(this)
                .setTitle("后端服务地址")
                .setMessage("填写已部署本平台的服务器地址。\n真机：局域网 IP 或 HTTPS 域名；模拟器：10.0.2.2。\n"
                        + "摄像头/麦克风预览要求 HTTPS 安全上下文。")
                .setView(input)
                .setPositiveButton("连接", (dialog, which) -> {
                    String u = input.getText().toString().trim();
                    if (u.isEmpty()) {
                        return;
                    }
                    if (!u.startsWith("http://") && !u.startsWith("https://")) {
                        u = "http://" + u;
                    }
                    while (u.endsWith("/")) {
                        u = u.substring(0, u.length() - 1);
                    }
                    serverUrl = u;
                    prefs.edit().putString(KEY_SERVER, u).apply();
                    loadApp();
                });
        if (firstRun) {
            builder.setCancelable(false);
        } else {
            builder.setNegativeButton("取消", null);
        }
        builder.show();
    }

    private void loadApp() {
        String url = serverUrl + "/";
        if ("user".equals(roleEntry)) {
            url += "#/user";
        } else if ("host".equals(roleEntry)) {
            url += "#/host";
        }
        web.loadUrl(url);
        Toast.makeText(this, "正在连接 " + serverUrl + "（" + roleEntry + "）", Toast.LENGTH_SHORT).show();
    }

    private void showConnectionError(String detail) {
        if (errorDialogShown) {
            return;
        }
        errorDialogShown = true;
        new AlertDialog.Builder(this)
                .setTitle("无法连接服务")
                .setMessage("地址：" + serverUrl + "\n原因：" + detail
                        + "\n\n请确认后端已启动、手机与服务器网络可达，且允许明文 HTTP（仅演示环境）。")
                .setPositiveButton("重新配置", (d, w) -> showServerDialog(false))
                .setNegativeButton("重试", (d, w) -> loadApp())
                .setOnDismissListener(d -> errorDialogShown = false)
                .show();
    }

    @Override
    public boolean onKeyDown(int keyCode, KeyEvent event) {
        if (keyCode == KeyEvent.KEYCODE_BACK && web.canGoBack()) {
            web.goBack();
            return true;
        }
        return super.onKeyDown(keyCode, event);
    }

    @Override
    protected void onDestroy() {
        web.destroy();
        super.onDestroy();
    }
}
