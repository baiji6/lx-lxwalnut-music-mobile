package com.lxwalnut.music.mobile.amdecrypt;

import android.util.Log;

import com.facebook.react.bridge.Promise;
import com.facebook.react.bridge.ReactApplicationContext;
import com.facebook.react.bridge.ReactContextBaseJavaModule;
import com.facebook.react.bridge.ReactMethod;

/**
 * Apple Music FairPlay (SAMPLE-AES) fMP4 decryption.
 *
 * The Rust library decrypts every sample with the templates fetched from the
 * Linglan key endpoint and rebuilds a progressive (seekable) MP4.
 */
public class AmDecryptModule extends ReactContextBaseJavaModule {

  private static final String TAG = "LX_AMDECRYPT";
  private static final boolean NATIVE_LOADED;

  static {
    boolean loaded;
    try {
      System.loadLibrary("amdecrypt");
      loaded = true;
    } catch (Throwable e) {
      Log.e(TAG, "load libamdecrypt failed", e);
      loaded = false;
    }
    NATIVE_LOADED = loaded;
  }

  public AmDecryptModule(ReactApplicationContext reactContext) {
    super(reactContext);
  }

  @Override
  public String getName() {
    return "AmDecryptModule";
  }

  @ReactMethod
  public void decryptFmp4(
      String inputPath, String outputPath, String prefetchJson, String songJson, Promise promise) {
    if (!NATIVE_LOADED) {
      promise.reject("E_AM_NATIVE", "native amdecrypt library is not available in this build");
      return;
    }
    if (inputPath == null || outputPath == null) {
      promise.reject("E_AM_ARG", "input/output path is required");
      return;
    }
    new Thread(
            () -> {
              try {
                long started = System.currentTimeMillis();
                int code = nativeDecryptFmp4(inputPath, outputPath, prefetchJson, songJson);
                if (code == 0) {
                  Log.i(TAG, "decrypt ok cost=" + (System.currentTimeMillis() - started) + "ms");
                  promise.resolve(outputPath);
                } else {
                  String error = nativeGetLastError();
                  Log.e(TAG, "decrypt failed code=" + code + " error=" + error);
                  promise.reject("E_AM_DECRYPT", error == null ? ("code " + code) : error);
                }
              } catch (Throwable e) {
                Log.e(TAG, "decrypt exception", e);
                promise.reject("E_AM_DECRYPT", e);
              }
            },
            "am-decrypt")
        .start();
  }

  private static native int nativeDecryptFmp4(
      String inputPath, String outputPath, String prefetchJson, String songJson);

  private static native String nativeGetLastError();
}
