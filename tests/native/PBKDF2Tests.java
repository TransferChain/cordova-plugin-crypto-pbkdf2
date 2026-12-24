import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.apache.cordova.CallbackContext;
import org.apache.cordova.CordovaPlugin;
import org.apache.cordova.PluginResult;
import org.json.JSONArray;
import org.json.JSONObject;
import com.transferchain.pbkdf2.PBKDF2;

public final class PBKDF2Tests {
    private static final ExecutorService POOL = Executors.newFixedThreadPool(2);
    private static int checks;

    private static CallbackContext call(CordovaPlugin plugin, String action, JSONArray args) throws Exception {
        plugin.cordova = () -> POOL;
        CallbackContext callback = new CallbackContext();
        if (!plugin.execute(action, args, callback)) throw new AssertionError("Unexpected action rejection");
        if (!callback.done.await(45, TimeUnit.SECONDS)) throw new AssertionError("Native call timeout");
        // The production guard is released in finally after the callback.
        POOL.submit(() -> {}).get();
        return callback;
    }

    private static Object success(CordovaPlugin plugin, String action, JSONArray args) throws Exception {
        CallbackContext callback = call(plugin, action, args);
        if (callback.failure != null) throw new AssertionError(callback.failure.toString());
        return callback.result instanceof PluginResult ? ((PluginResult) callback.result).value : callback.result;
    }

    private static void rejected(CordovaPlugin plugin, String action, JSONArray args, String code) throws Exception {
        CallbackContext callback = call(plugin, action, args);
        if (callback.result != null) throw new AssertionError("Rejected operation released output");
        if (!(callback.failure instanceof JSONObject) ||
                !((JSONObject) callback.failure).getString("code").equals(code) ||
                ((JSONObject) callback.failure).getString("message").isBlank()) {
            throw new AssertionError("Expected " + code + ", received " + callback.failure);
        }
        checks++;
    }

    private static String binary(byte[] value) { return Base64.getEncoder().encodeToString(value); }
    private static String hex(byte[] value) { return HexFormat.of().formatHex(value); }
    private static byte[] bytes(String value) { return HexFormat.of().parseHex(value); }
    private static void equal(Object actual, Object expected) {
        if (!actual.equals(expected)) throw new AssertionError("Vector mismatch: " + actual + " != " + expected);
        checks++;
    }

    @SuppressWarnings("unchecked")

    private static void pbkdf2() throws Exception {
        JSONArray vectors = new JSONArray(Files.readString(Path.of(System.getProperty("pluginTestRoot", "."), "tests/fixtures/pbkdf2-vectors.json")));
        for (int i = 0; i < vectors.length(); i++) {
            JSONObject vector = vectors.getJSONObject(i);
            byte[] output = (byte[]) success(new PBKDF2(), "derive", new JSONArray().put(vector).put(vector.getString("salt")));
            equal(hex(output), vector.getString("hex"));
        }
        JSONObject options = new JSONObject().put("password", "password").put("iterations", 1).put("keyLength", 32);
        byte[] output = (byte[]) success(new PBKDF2(), "derive", new JSONArray().put(options).put(binary("salt".getBytes(StandardCharsets.UTF_8))));
        equal(hex(output), vectors.getJSONObject(0).getString("hex"));
        for (Object invalid : new Object[] {0, -1, 2000001, true, "1", 1.5}) {
            options.put("iterations", invalid);
            rejected(new PBKDF2(), "derive", new JSONArray().put(options).put("c2FsdA=="), "INVALID_ARGUMENT");
        }
        options.put("iterations", 1);
        rejected(new PBKDF2(), "derive", new JSONArray().put(options).put(""), "INVALID_ARGUMENT");
        byte[] unsalted = (byte[]) success(new PBKDF2(), "deriveBytes", new JSONArray().put(options).put("")
                .put(binary("password".getBytes(StandardCharsets.UTF_8))));
        equal(hex(unsalted), "c1232f10f62715fda06ae7c0a2037ca19b33cf103b727ba56d870c11f290a2ab");
        options.put("keyLength", 0);
        rejected(new PBKDF2(), "derive", new JSONArray().put(options).put("c2FsdA=="), "INVALID_ARGUMENT");
    }

    public static void main(String[] args) throws Exception {
        try {
            pbkdf2();
            System.out.println("PASS: " + checks + " checks");
        } finally { POOL.shutdownNow(); }
    }
}
