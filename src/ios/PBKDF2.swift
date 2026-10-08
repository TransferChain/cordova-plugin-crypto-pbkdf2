import Foundation
import CoreFoundation
import CommonCrypto
#if canImport(Cordova)
import Cordova
#endif

@objc(PBKDF2)
final class PBKDF2: CDVPlugin {
    @objc(derive:)
    func derive(_ command: CDVInvokedUrlCommand) {
        run("derive", command)
    }

    // Cordova dispatches this closure to a GCD background queue. There is no
    // shared busy flag; independent calls can run with their own buffers.
    private func run(_ action: String, _ command: CDVInvokedUrlCommand) {
        // EXECUTION AND CALLBACK LIFETIME
        // The Cordova entry point only schedules work; this closure performs validation
        // and derivation. A successful calculation produces one binary result, while a
        // validation/provider failure produces one structured error. Do not send success
        // from a finally/defer block, because that block also runs after failure.
        //
        // All derivation state is local to this request. Independent requests may run
        // concurrently, but the application's shared worker decides how many to submit.
        // Dropping a JS Promise does not cancel a native derivation already in progress;
        // cleanup must complete on the native side before its buffers can be released.
        commandDelegate.run(inBackground: {
            do {
                guard command.arguments.count == 2,
                      let options = command.arguments[0] as? [String: Any] else {
                    throw Self.invalid("Expected one options object.")
                }

                let result = try Self.perform(action, options, command.arguments)

                self.commandDelegate.send(result, callbackId: command.callbackId)
            } catch let error as Failure {
                self.fail(command, error.code, error.message)
            } catch {
                self.fail(command, "OPERATION_FAILED", "Native PBKDF2 operation failed.")
            }
        })
    }

    // defer cleans up locally owned temporary data on both success and failure.
    // Keep parameter bounds aligned with the www bridge and Android implementation.
    private static func perform(_ action: String, _ options: [String: Any],
                                _ args: [Any]) throws -> CDVPluginResult {
        let iterations = try integer(options, "iterations", 1, 2000000)
        let keyLength = try integer(options, "keyLength", 1, 1024)
        let hash = try (options["hash"] == nil ? "SHA256" : string(options, "hash"))

        guard hash == "SHA256" || hash == "SHA512" else {
            throw invalid("hash must be SHA256 or SHA512.")
        }

        // WHY Data AND SCOPED POINTER BORROWS
        // Data stores the encoded bytes needed by the native provider. var allows
        // resetBytes in defer on both success and failure. UTF-8 byte count differs
        // from String character count, and embedded NUL must remain part of the input.
        //
        // Data has value semantics and may share copy-on-write storage. Local resetBytes
        // is not a promise to erase every bridge/provider copy. withUnsafeBytes pointers
        // are valid only inside their synchronous closures. Do not capture those pointers
        // in asynchronous tasks or return them as handles.
        var password = try Self.password(options)

        defer { password.resetBytes(in: 0..<password.count) }

        var salt = try bytes(args, 1, "salt", 1, 1024)

        defer { salt.resetBytes(in: 0..<salt.count) }

        var output = Data(count: keyLength)

        defer { output.resetBytes(in: 0..<output.count) }

        // Capture byte lengths before borrowing Data storage. The pointers below are
        // valid only inside their closures and must never be retained by async work.
        let passwordLength = password.count
        let saltLength = salt.count

        // BORROWED POINTERS AND LENGTH UNITS
        // These nested closures keep password, salt and output storage valid throughout
        // the synchronous CommonCrypto call. Lengths are byte counts after UTF-8 encoding;
        // password character count is not interchangeable with encoded byte count.
        // The output length is already in bytes here, unlike Android PBEKeySpec's bits.
        //
        // The provider writes into the output allocation supplied below. Inspect its
        // status before constructing a success callback; on failure, defer still wipes
        // the locally owned buffers. Never send a partially derived key.
        let status = password.withUnsafeBytes { passwordBytes in
            salt.withUnsafeBytes { saltBytes in
                output.withUnsafeMutableBytes { outputBytes in
                    // CommonCrypto receives UTF-8 bytes and explicit lengths. Do not use C-string
                    // length: an embedded NUL is valid password data and must not truncate input.
                    CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2),
                        passwordBytes.baseAddress?.assumingMemoryBound(to: Int8.self), passwordLength,
                        saltBytes.baseAddress?.assumingMemoryBound(to: UInt8.self), saltLength,
                        CCPseudoRandomAlgorithm(hash == "SHA256" ? kCCPRFHmacAlgSHA256 : kCCPRFHmacAlgSHA512),
                        UInt32(iterations), outputBytes.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        keyLength)
                }
            }
        }

        guard status == kCCSuccess else {
            throw Failure(code: "OPERATION_FAILED", message: "Native PBKDF2 operation failed.")
        }

        return CDVPluginResult(status: CDVCommandStatus_OK, messageAsArrayBuffer: output)
    }

    private static func password(_ options: [String: Any]) throws -> Data {
        let value = try string(options, "password")

        guard value.utf16.count <= 1024 else {
            throw invalid("password exceeds 1024 UTF-16 units.")
        }

        return Data(value.utf8)
    }

    private static func integer(_ options: [String: Any], _ name: String,
                                _ min: Int, _ max: Int) throws -> Int {
        // NUMBER BRIDGING AND SAFE CASTS
        // NSNumber represents both JSON numbers and booleans. Exclude CFBoolean so true
        // does not become a valid iteration count. Require a finite integral value before
        // Int conversion; otherwise 1.5 could be truncated to 1. Bounds also ensure the
        // later UInt32 iteration cast is representable. Keep checks ahead of casts and
        // do not clamp rejected values, which would silently derive a different key.
        guard let value = options[name] as? NSNumber,
              CFGetTypeID(value) != CFBooleanGetTypeID() else {
            throw invalid("\(name) must be an integer.")
        }

        let number = value.doubleValue

        guard number.isFinite, number.rounded(.towardZero) == number,
              number >= Double(min), number <= Double(max) else {
            throw invalid("\(name) is outside the supported integer range.")
        }

        return Int(number)
    }

    private static func string(_ options: [String: Any], _ name: String) throws -> String {
        guard let value = options[name] as? String else {
            throw invalid("\(name) must be a string.")
        }

        return value
    }

    private static func bytes(_ args: [Any], _ index: Int, _ name: String,
                              _ min: Int, _ max: Int) throws -> Data {
        guard let value = args[index] as? Data,
              value.count >= min, value.count <= max else {
            throw invalid("\(name) must be an ArrayBuffer within the byte limits.")
        }

        return value
    }

    private static func invalid(_ message: String) -> Failure {
        return Failure(code: "INVALID_ARGUMENT", message: message)
    }

    private struct Failure: Error {
        let code: String
        let message: String
    }

    private func fail(_ command: CDVInvokedUrlCommand, _ code: String, _ message: String) {
        let error = ["code": code, "message": message,
                     "name": code == "INVALID_ARGUMENT" ? "ArgumentError" : "OperationError"]

        commandDelegate.send(CDVPluginResult(status: CDVCommandStatus_ERROR,
                                            messageAs: error), callbackId: command.callbackId)
    }
}
