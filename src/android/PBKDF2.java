package com.transferchain.pbkdf2;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.nio.charset.StandardCharsets;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.params.KeyParameter;
import org.apache.cordova.CallbackContext;
import org.apache.cordova.CordovaArgs;
import org.apache.cordova.PluginResult;
import org.apache.cordova.CordovaPlugin;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * Uses the pinned Bouncy Castle lightweight PBKDF2 provider to derive keys.
 * Update the JS allowlist and iOS mapping together when adding a hash.
 */
public final class PBKDF2 extends CordovaPlugin {
    private static final AtomicInteger ACTIVE = new AtomicInteger();
    // Match the application worker and patched Device processor-count API.
    private static final int CAPACITY = Math.max(1, Runtime.getRuntime().availableProcessors() - 1);
    private final Object lifecycle = new Object();
    private long generation;
    private boolean destroyed;
    @Override public void onReset() { synchronized (lifecycle) { generation++; } }
    @Override public void onDestroy() {
        synchronized (lifecycle) { destroyed = true; generation++; }
    }
    private static PluginResult error(String code) {
        JSONObject value = new JSONObject();
        try {
            value.put("name", code.equals("INVALID_ARGUMENT") ? "ArgumentError" : "OperationError");
            value.put("code", code); value.put("message", "Native PBKDF2 operation rejected.");
        } catch (JSONException impossible) { throw new IllegalStateException(); }
        return new PluginResult(PluginResult.Status.ERROR, value);
    }
    @Override public boolean execute(String action, JSONArray args, CallbackContext callback) {
        if (!action.equals("derive") && !action.equals("deriveBytes")) return false;
        final long epoch;
        synchronized (lifecycle) {
            if (destroyed) { callback.sendPluginResult(error("CANCELLED")); return true; }
            epoch = generation;
        }
        if (ACTIVE.incrementAndGet() > CAPACITY) {
            ACTIVE.decrementAndGet(); callback.sendPluginResult(error("BUSY")); return true;
        }
        try {
            cordova.getThreadPool().execute(() -> {
                PluginResult result;
                try {
                    if (args.length() != (action.equals("deriveBytes") ? 3 : 2) || !(args.opt(0) instanceof JSONObject)) throw new IllegalArgumentException();
                    synchronized (lifecycle) {
                        if (destroyed || generation != epoch) throw new IllegalStateException();
                    }
                    result = perform(action, new CordovaArgs(args));
                } catch (CryptoFailure failure) { result = failure(failure.code, failure.getMessage());
                } catch (IllegalArgumentException invalid) { result = error("INVALID_ARGUMENT");
                } catch (SecurityException authentication) { result = error("AUTHENTICATION_FAILED");
                } catch (OutOfMemoryError memory) { result = error("RESOURCE_LIMIT");
                } catch (LinkageError provider) { result = error("UNSUPPORTED_ALGORITHM");
                } catch (Exception failure) { result = error("OPERATION_FAILED");
                } finally {
                    ACTIVE.decrementAndGet();
                }
                synchronized (lifecycle) {
                    callback.sendPluginResult(destroyed || generation != epoch ? error("CANCELLED") : result);
                }
            });
        } catch (RuntimeException failure) {
            ACTIVE.decrementAndGet(); callback.sendPluginResult(error("OPERATION_FAILED"));
        }
        return true;
    }

    // Validate native bounds even when the JS bridge has already checked input.
    // Temporary byte arrays registered here are wiped in the finally block.
    static PluginResult perform(String action, CordovaArgs args) throws Exception {
        JSONObject options = args.getJSONObject(0);

        // WHY REQUEST-LOCAL MUTABLE ARRAYS
        // byte[] matches Java crypto APIs and can be overwritten. This ArrayList tracks
        // all temporary arrays needing cleanup, including copies of provider output.
        // Clearing the list would only drop references; finally overwrites the arrays.
        // Java byte is signed but retains all eight bits when mapped to JS Uint8Array.
        //
        // The list belongs to one invocation. No lock is required for this local state;
        // moving it to a static cache would let one request erase another request's key.
        // Immutable password Strings and provider-internal copies are separate ownership
        // boundaries and are not wiped by clearing these arrays.
        List<byte[]> buffers = new ArrayList<>();

        try {

            int iterations = integer(options, "iterations", 1, 2000000);
            int keyLength = integer(options, "keyLength", 1, 1024);
            String hash = options.has("hash") ? string(options, "hash") : "SHA256";

            if (!hash.equals("SHA256") && !hash.equals("SHA512")) {
                throw invalid("hash must be SHA256 or SHA512.");
            }

            // Only the raw byte contract has callers that derive without a salt.
            boolean binary = action.equals("deriveBytes");
            byte[] salt = bytes(args, 1, "salt", binary ? 0 : 1, 1024, buffers);
            byte[] input;
            if (binary) {
                input = bytes(args, 2, "password", 0, 4096, buffers);
            } else {
                input = password(options).getBytes(StandardCharsets.UTF_8);
                buffers.add(input);
            }
            // Request-local lightweight API: no global provider registration.
            PKCS5S2ParametersGenerator generator = new PKCS5S2ParametersGenerator(
                    hash.equals("SHA256") ? new SHA256Digest() : new SHA512Digest());
            generator.init(input, salt, iterations);
            byte[] output = ((KeyParameter) generator.generateDerivedParameters(keyLength * 8)).getKey();
            buffers.add(output);
            return new PluginResult(PluginResult.Status.OK, output);
        } finally {
            for (byte[] buffer : buffers) Arrays.fill(buffer, (byte) 0);
        }
    }

    private static String password(JSONObject options) throws CryptoFailure {
        String value = string(options, "password");

        if (value.length() > 1024) throw invalid("password exceeds 1024 UTF-16 units.");

        for (int index = 0; index < value.length(); index++) {
            char ch = value.charAt(index);

            if (Character.isHighSurrogate(ch)) {
                if (++index >= value.length() || !Character.isLowSurrogate(value.charAt(index))) {
                    throw invalid("password must contain valid Unicode scalar values.");
                }
            } else if (Character.isLowSurrogate(ch)) {
                throw invalid("password must contain valid Unicode scalar values.");
            }
        }

        return value;
    }

    private static int integer(JSONObject options, String name, int min, int max)
            throws CryptoFailure {
        Object value = options.opt(name);

        if (!(value instanceof Number)) throw invalid(name + " must be an integer.");

        // JSON Number does not imply an integer. Reject fractions and non-finite values
        // before casting, so invalid costs cannot be silently rounded or truncated.
        double number = ((Number) value).doubleValue();

        if (!Double.isFinite(number) || number != Math.rint(number) || number < min || number > max) {
            throw invalid(name + " is outside the supported integer range.");
        }

        return (int) number;
    }

    private static String string(JSONObject options, String name) throws CryptoFailure {
        Object value = options.opt(name);

        if (!(value instanceof String)) throw invalid(name + " must be a string.");

        return (String) value;
    }

    private static byte[] bytes(CordovaArgs args, int index, String name, int min, int max,
            List<byte[]> buffers) throws CryptoFailure {
        Object encoded = args.opt(index);

        if (!(encoded instanceof String) || ((String) encoded).length() > 4 * ((max + 2) / 3)) {
            throw invalid(name + " must be an ArrayBuffer within the byte limits.");
        }

        byte[] value;

        try {
            value = args.getArrayBuffer(index);
        } catch (Exception error) {
            throw invalid(name + " must be an ArrayBuffer.");
        }

        buffers.add(value);
        if (value.length < min || value.length > max) {
            throw invalid(name + " is outside the supported byte range.");
        }

        return value;
    }

    private static CryptoFailure invalid(String message) {
        return new CryptoFailure("INVALID_ARGUMENT", message);
    }

    private static final class CryptoFailure extends Exception {
        final String code;

        CryptoFailure(String code, String message) {
            super(message);
            this.code = code;
        }
    }

    private static void fail(CallbackContext callback, String code, String message) {
        callback.sendPluginResult(failure(code, message));
    }

    private static PluginResult failure(String code, String message) {
        JSONObject error = new JSONObject();

        try {
            error.put("code", code);
            error.put("message", message);
            error.put("name", code.equals("INVALID_ARGUMENT") ? "ArgumentError" : "OperationError");
        } catch (JSONException impossible) {
            return new PluginResult(PluginResult.Status.ERROR, "Native crypto operation failed.");
        }

        return new PluginResult(PluginResult.Status.ERROR, error);
    }
}
