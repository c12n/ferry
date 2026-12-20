import XCTest

/// Adding a device: the button on the main screen opens the sheet, where the steps, the QR code
/// and the file are. The code works only while the sheet is open and for 10 minutes after.
final class AddDeviceTests: TetherUITestCase {
    func testBeforeAnyDeviceTheButtonOpensTheStepsAndTheQRCode() {
        launch(.waiting)
        let open = reveal(element("add.open"))
        XCTAssertTrue(open.exists)
        XCTAssertTrue(open.label.contains("Add a device"), open.label)
        open.tap()
        XCTAssertTrue(element("add.step1").waitForExistence(timeout: 5))
        XCTAssertTrue(reveal(element("add.qr")).exists)
        XCTAssertEqual(element("add.qr").label, "QR code for the next device")
        XCTAssertTrue(element("add.codeWindow").exists)
    }

    func testTheComputerPathShowsThePageAddressAndTheFile() {
        launch(.noDevices)
        reveal(element("add.open")).tap()
        XCTAssertTrue(element("add.kind").waitForExistence(timeout: 5))
        app.buttons["Computer"].tap()
        XCTAssertTrue(reveal(element("add.address")).exists)
        XCTAssertTrue(element("add.address").value as? String == "http://172.20.10.1"
                      || (element("add.address").value as? String)?.hasPrefix("http://") == true)
        let share = reveal(element("add.share"))
        XCTAssertTrue(share.exists)
    }

    func testOnceADeviceExistsTheButtonSaysAddAnotherDevice() {
        launch(.sharing)
        let open = reveal(element("add.open"))
        XCTAssertTrue(open.label.contains("Add another device"), open.label)
        open.tap()
        XCTAssertTrue(reveal(element("add.qr")).exists, "a fresh code for the next device")
    }

    func testClosingTheSheetReturnsToTheMainScreen() {
        launch(.sharing)
        reveal(element("add.open")).tap()
        XCTAssertTrue(element("add.done").waitForExistence(timeout: 5))
        element("add.done").tap()
        XCTAssertTrue(reveal(element("add.open")).exists)
        XCTAssertFalse(element("add.qr").exists, "the code isn't on the main screen")
    }
}
