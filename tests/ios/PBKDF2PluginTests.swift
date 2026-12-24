import XCTest
import Cordova
import CryptoTestSupport
@testable import NativeCryptoPlugins

final class PBKDF2PluginTests: XCTestCase {
    private func invoke(_ plugin: CDVPlugin, _ action: String, _ args: [Any],
                        file: StaticString = #filePath, line: UInt = #line) throws -> CDVPluginResult {
        let done = expectation(description: action)
        done.assertForOverFulfill = true
        let delegate = CryptoTestDelegate()
        var captured: CDVPluginResult?
        delegate.onResult = { result in
            captured = result
            done.fulfill()
        }
        plugin.commandDelegate = delegate
        let command = CDVInvokedUrlCommand(arguments: args, callbackId: "test",
                                          className: "test", methodName: action)
        _ = plugin.perform(NSSelectorFromString(action + ":"), with: command)
        wait(for: [done], timeout: 60)
        return try XCTUnwrap(captured, file: file, line: line)
    }

    private func ok(_ plugin: CDVPlugin, _ action: String, _ args: [Any],
                    file: StaticString = #filePath, line: UInt = #line) throws -> CDVPluginResult {
        let result = try invoke(plugin, action, args)
        XCTAssertEqual(result.status.intValue, Int(CDVCommandStatus_OK.rawValue), file: file, line: line)
        return result
    }

    private func rejects(_ plugin: CDVPlugin, _ action: String, _ args: [Any], _ code: String,
                         file: StaticString = #filePath, line: UInt = #line) throws {
        let result = try invoke(plugin, action, args)
        XCTAssertEqual(result.status.intValue, Int(CDVCommandStatus_ERROR.rawValue), file: file, line: line)
        let error = try XCTUnwrap(result.message as? [String: Any])
        XCTAssertEqual(error["code"] as? String, code, file: file, line: line)
        XCTAssertFalse((error["message"] as? String ?? "").isEmpty, file: file, line: line)
    }

    private func binary(_ message: Any?) throws -> Data {
        let value = try XCTUnwrap(message as? [String: Any])
        XCTAssertEqual(value["CDVType"] as? String, "ArrayBuffer")
        let encoded = try XCTUnwrap(value["data"] as? String)
        return try XCTUnwrap(Data(base64Encoded: encoded))
    }

    private func parts(_ result: CDVPluginResult) throws -> [Any] {
        let message = try XCTUnwrap(result.message as? [String: Any])
        XCTAssertEqual(message["CDVType"] as? String, "MultiPart")
        return try XCTUnwrap(message["messages"] as? [Any])
    }

    private func hex(_ bytes: Data) -> String {
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    private func unhex(_ text: String) -> Data {
        let characters = Array(text)
        return Data(stride(from: 0, to: characters.count, by: 2).map {
            UInt8(String(characters[$0...($0 + 1)]), radix: 16)!
        })
    }

    func testPBKDF2VectorsAndBounds() throws {
        for (hash, expected) in [
            ("SHA256", "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"),
            ("SHA512", "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252")
        ] {
            var options: [String: Any] = ["password": "password", "iterations": 1, "keyLength": 32, "hash": hash]
            let derived = try binary(ok(PBKDF2(), "derive", [options, Data("salt".utf8)]).message)
            XCTAssertEqual(hex(derived), expected)
            try rejects(PBKDF2(), "derive", [options, Data()], "INVALID_ARGUMENT")
            _ = try ok(PBKDF2(), "deriveBytes", [options, Data(), Data("password".utf8)])
            options["iterations"] = 0
            try rejects(PBKDF2(), "derive", [options, Data("salt".utf8)], "INVALID_ARGUMENT")
        }
    }

}
