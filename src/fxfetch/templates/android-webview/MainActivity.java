package app.shell;

import android.app.Activity;
import android.graphics.Insets;
import android.net.Uri;
import android.net.http.SslError;
import android.os.Build;
import android.os.Bundle;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.view.WindowInsets;
import android.webkit.ServiceWorkerClient;
import android.webkit.ServiceWorkerController;
import android.webkit.SslErrorHandler;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.Toolbar;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import org.json.JSONArray;
import org.json.JSONObject;

public final class MainActivity extends Activity {
    private static final String ASSET_HOST = "appassets.androidplatform.net";
    private static final String OFFLINE_URL = "https://appassets.androidplatform.net/site/index.html";
    private WebView view;
    private ProgressBar progressBar;
    private String entryUrl;
    private boolean hasOffline;
    private boolean hasOfflineFont;
    private volatile boolean offlineMode;
    private String rejectedSslUrl;
    private boolean sawSslRejection;
    private final Set<String> offlineAllowlist = new HashSet<String>();

    private static boolean isHttp(Uri uri) {
        return "https".equalsIgnoreCase(uri.getScheme()) || "http".equalsIgnoreCase(uri.getScheme());
    }

    private boolean isLocalAsset(Uri uri) {
        if (!"https".equals(uri.getScheme()) || !ASSET_HOST.equals(uri.getAuthority())
                || uri.getQuery() != null) return false;
        String path = uri.getPath();
        if (path == null || !path.equals(uri.getEncodedPath())) return false;
        if (path.contains("..") || path.contains("\\")) return false;
        if ("/licenses/offline-sc.txt".equals(path) || "/site/assets/offline-sc.otf".equals(path)
                || "/site/index.html".equals(path) || "/site/assets/style.css".equals(path)
                || path.matches("/site/assets/[a-f0-9]{64}\\.(png|jpg|jpeg|webp|gif|woff2)")) {
            return true;
        }
        return path.startsWith("/site/") && offlineAllowlist.contains(path);
    }

    private void loadOfflineManifest() {
        try (InputStream input = getAssets().open("site/manifest.json")) {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            byte[] buffer = new byte[1024];
            int count;
            while ((count = input.read(buffer)) != -1) {
                if (bytes.size() + count > 32 * 1024) return;
                bytes.write(buffer, 0, count);
            }
            JSONObject manifest = new JSONObject(bytes.toString("UTF-8"));
            JSONArray paths = manifest.optJSONArray("paths");
            if (paths != null) {
                for (int i = 0; i < paths.length() && i < 256; i++) {
                    String item = paths.optString(i, "");
                    if (item.matches("/site/[A-Za-z0-9_-]{1,80}\\.html?")) {
                        offlineAllowlist.add(item);
                    }
                }
            }
        } catch (Exception ignored) {
            // Optional multi-page allowlist; built-in paths remain active.
        }
    }

    private static WebResourceResponse blocked() {
        return new WebResourceResponse("text/plain", "UTF-8", 403, "Forbidden",
                new HashMap<String, String>(), new ByteArrayInputStream(new byte[0]));
    }

    private WebResourceResponse localResponse(Uri uri) {
        if (!isLocalAsset(uri)) return blocked();
        String path = uri.getPath();
        String mime = "text/html";
        String encoding = "UTF-8";
        if (path.endsWith(".otf")) { mime = "font/otf"; encoding = null; }
        else if (path.endsWith(".woff2")) { mime = "font/woff2"; encoding = null; }
        else if (path.endsWith(".txt")) mime = "text/plain";
        else if (path.endsWith(".css")) mime = "text/css";
        else if (path.endsWith(".png")) { mime = "image/png"; encoding = null; }
        else if (path.endsWith(".jpg") || path.endsWith(".jpeg")) { mime = "image/jpeg"; encoding = null; }
        else if (path.endsWith(".webp")) { mime = "image/webp"; encoding = null; }
        else if (path.endsWith(".gif")) { mime = "image/gif"; encoding = null; }
        Map<String, String> headers = new HashMap<String, String>();
        headers.put("Cache-Control", "no-store");
        headers.put("X-Content-Type-Options", "nosniff");
        headers.put("Content-Security-Policy", "default-src 'none'; img-src 'self'; font-src 'self'; style-src 'self' 'unsafe-inline'; "
                + "script-src 'none'; connect-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'");
        try {
            return new WebResourceResponse(mime, encoding, 200, "OK", headers,
                    getAssets().open(path.substring(1)));
        } catch (IOException error) {
            return blocked();
        }
    }

    private void showLocalError(String title, String message) {
        if (progressBar != null) progressBar.setVisibility(View.GONE);
        String hint = hasOffline ? "<p>可从右上角菜单切换至「离线页面」或「重新联网」。</p>" : "<p>请检查网络或证书状态后重试。</p>";
        String html = "<!doctype html><html><head><meta charset='utf-8'>"
                + "<meta name='viewport' content='width=device-width,initial-scale=1'>"
                + "<style>body{font-family:sans-serif;padding:24px;color:#222;line-height:1.6;}"
                + "h2{margin:0 0 12px;font-size:18px;}p{margin:8px 0;color:#555;}</style></head>"
                + "<body><h2>" + title + "</h2><p>" + message + "</p>" + hint + "</body></html>";
        view.loadDataWithBaseURL("https://" + ASSET_HOST + "/error.html", html, "text/html", "UTF-8", null);
    }

    private void openOffline() {
        if (!hasOffline) return;
        offlineMode = true;
        view.stopLoading();
        if (progressBar != null) progressBar.setVisibility(View.GONE);
        WebSettings settings = view.getSettings();
        settings.setJavaScriptEnabled(false);
        settings.setDomStorageEnabled(false);
        settings.setCacheMode(WebSettings.LOAD_NO_CACHE);
        settings.setBlockNetworkLoads(true);
        ServiceWorkerController.getInstance().getServiceWorkerWebSettings().setBlockNetworkLoads(true);
        view.loadUrl(OFFLINE_URL);
    }

    private void openOnline() {
        view.stopLoading();
        offlineMode = false;
        rejectedSslUrl = null;
        sawSslRejection = false;
        WebSettings settings = view.getSettings();
        settings.setBlockNetworkLoads(false);
        ServiceWorkerController.getInstance().getServiceWorkerWebSettings().setBlockNetworkLoads(false);
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setCacheMode(WebSettings.LOAD_DEFAULT);
        view.loadUrl(entryUrl);
    }

    private static void applySystemBarInsets(View root) {
        root.setFitsSystemWindows(true);
        root.setOnApplyWindowInsetsListener(new View.OnApplyWindowInsetsListener() {
            @Override public WindowInsets onApplyWindowInsets(View target, WindowInsets insets) {
                if (Build.VERSION.SDK_INT >= 30) {
                    Insets bars = insets.getInsets(WindowInsets.Type.systemBars());
                    target.setPadding(bars.left, bars.top, bars.right, bars.bottom);
                } else {
                    target.setPadding(
                            insets.getSystemWindowInsetLeft(),
                            insets.getSystemWindowInsetTop(),
                            insets.getSystemWindowInsetRight(),
                            insets.getSystemWindowInsetBottom()
                    );
                }
                return insets;
            }
        });
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        try (InputStream input = getAssets().open("config.json")) {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            byte[] buffer = new byte[1024];
            int count;
            while ((count = input.read(buffer)) != -1) bytes.write(buffer, 0, count);
            JSONObject config = new JSONObject(bytes.toString("UTF-8"));
            entryUrl = config.getString("url");
            hasOffline = config.optBoolean("offline", false);
            try (InputStream font = getAssets().open("site/assets/offline-sc.otf")) {
                hasOfflineFont = font.read() != -1;
            } catch (IOException missing) { hasOfflineFont = false; }
            if (!isHttp(Uri.parse(entryUrl))) { finish(); return; }
        } catch (Exception error) {
            finish();
            return;
        }
        if (hasOffline) loadOfflineManifest();
        view = new WebView(this);
        WebSettings settings = view.getSettings();
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setAllowFileAccessFromFileURLs(false);
        settings.setAllowUniversalAccessFromFileURLs(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        settings.setSupportMultipleWindows(false);
        settings.setUseWideViewPort(true);
        settings.setLoadWithOverviewMode(true);
        WebView.setWebContentsDebuggingEnabled(false);
        ServiceWorkerController workers = ServiceWorkerController.getInstance();
        workers.getServiceWorkerWebSettings().setAllowFileAccess(false);
        workers.getServiceWorkerWebSettings().setAllowContentAccess(false);
        workers.setServiceWorkerClient(new ServiceWorkerClient() {
            @Override public WebResourceResponse shouldInterceptRequest(WebResourceRequest request) {
                Uri uri = request.getUrl();
                if (offlineMode || !isHttp(uri) || ASSET_HOST.equalsIgnoreCase(uri.getHost())) return blocked();
                return null;
            }
        });
        view.setWebChromeClient(new WebChromeClient() {
            @Override public void onProgressChanged(WebView web, int progress) {
                if (progressBar == null) return;
                if (offlineMode || progress >= 100) {
                    progressBar.setVisibility(View.GONE);
                } else {
                    progressBar.setVisibility(View.VISIBLE);
                    progressBar.setProgress(progress);
                }
            }
        });
        view.setWebViewClient(new WebViewClient() {
            private boolean refuse(Uri uri) {
                return offlineMode ? !isLocalAsset(uri)
                        : !isHttp(uri) || ASSET_HOST.equalsIgnoreCase(uri.getHost());
            }
            @Override public boolean shouldOverrideUrlLoading(WebView web, WebResourceRequest request) {
                return refuse(request.getUrl());
            }
            @Override public boolean shouldOverrideUrlLoading(WebView web, String url) {
                return refuse(Uri.parse(url));
            }
            @Override public WebResourceResponse shouldInterceptRequest(WebView web, WebResourceRequest request) {
                Uri uri = request.getUrl();
                if (offlineMode) return localResponse(uri);
                if (!isHttp(uri) || ASSET_HOST.equalsIgnoreCase(uri.getHost())) return blocked();
                return null;
            }
            @Override public void onReceivedError(WebView web, WebResourceRequest request, WebResourceError error) {
                // Failed subresources never replace the main page. Certificate failures remain cancelled.
                if (request.isForMainFrame() && !offlineMode && isHttp(request.getUrl())
                        && !ASSET_HOST.equalsIgnoreCase(request.getUrl().getHost())) {
                    if (request.getUrl().toString().equals(rejectedSslUrl)) {
                        showLocalError("证书校验未通过", "目标站点证书未能验证，已停止加载。");
                    } else if (error.getErrorCode() == WebViewClient.ERROR_FAILED_SSL_HANDSHAKE) {
                        showLocalError("安全连接失败", "未能与目标站点建立安全连接。");
                    } else if (!sawSslRejection && hasOffline) openOffline();
                    else showLocalError("页面无法加载", "网络连接失败或目标站点暂时不可达。");
                }
            }
            @Override public void onReceivedSslError(WebView web, SslErrorHandler handler, SslError error) {
                rejectedSslUrl = error.getUrl();
                sawSslRejection = true;
                handler.cancel();
            }
        });

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        applySystemBarInsets(layout);
        if (hasOffline) {
            Toolbar toolbar = new Toolbar(this);
            toolbar.setTitle(getTitle());
            layout.addView(toolbar, new LinearLayout.LayoutParams(-1, -2));
            setActionBar(toolbar);
        }
        progressBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progressBar.setMax(100);
        progressBar.setVisibility(View.GONE);
        int barHeight = Math.max(2, (int) (3 * getResources().getDisplayMetrics().density));
        layout.addView(progressBar, new LinearLayout.LayoutParams(-1, barHeight));
        layout.addView(view, new LinearLayout.LayoutParams(-1, 0, 1));
        setContentView(layout);
        // Try the complete original URL first. Only the explicit menu action retries it.
        openOnline();
    }

    @Override public boolean onCreateOptionsMenu(Menu menu) {
        if (hasOffline) {
            menu.add(Menu.NONE, 1, 1, "离线页面");
            menu.add(Menu.NONE, 2, 2, "重新联网");
            if (hasOfflineFont) menu.add(Menu.NONE, 3, 3, "字体许可");
        }
        return super.onCreateOptionsMenu(menu) || hasOffline;
    }

    @Override public boolean onOptionsItemSelected(MenuItem item) {
        if (item.getItemId() == 1) { openOffline(); return true; }
        if (item.getItemId() == 3 && hasOfflineFont) {
            openOffline();
            view.loadUrl("https://" + ASSET_HOST + "/licenses/offline-sc.txt");
            return true;
        }
        if (item.getItemId() == 2) { openOnline(); return true; }
        return super.onOptionsItemSelected(item);
    }

    @Override public void onBackPressed() {
        if (!offlineMode && view.canGoBack()) view.goBack();
        else super.onBackPressed();
    }

    @Override protected void onDestroy() {
        if (view != null) {
            ServiceWorkerController workers = ServiceWorkerController.getInstance();
            workers.getServiceWorkerWebSettings().setBlockNetworkLoads(true);
            workers.setServiceWorkerClient(null);
            view.stopLoading();
            view.destroy();
        }
        super.onDestroy();
    }
}
