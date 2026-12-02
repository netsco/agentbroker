import Testing
@testable import AgentBrokerCore

@Suite struct PasswordCharactersTests {
    @Test func readsPositionsHoweverTheyAreWritten() {
        #expect(PasswordCharacters.positions("2 5 9") == [2, 5, 9])
        #expect(PasswordCharacters.positions("2, 5 and 9") == [2, 5, 9])
        #expect(PasswordCharacters.positions("2nd, 5th & 9th") == [2, 5, 9])
        #expect(PasswordCharacters.positions("#3 #7") == [3, 7])
        #expect(PasswordCharacters.positions("9, 2") == [9, 2])
        #expect(PasswordCharacters.positions("0 1000 abc 4") == [4])
        #expect(PasswordCharacters.positions("") == [])
    }

    @Test func picksOnlyThoseCharacters() {
        let r = PasswordCharacters.pick("Sécret 1!", at: [2, 7, 8, 20])
        #expect(r.map(\.position) == [2, 7, 8, 20])
        #expect(r.map(\.character) == ["é", " ", "1", nil])
        #expect(PasswordCharacters.pick("a👍b", at: [2])[0].character == "👍")
    }

    @Test func describesLookalikes() {
        #expect(PasswordCharacters.describe("0") == "zero")
        #expect(PasswordCharacters.describe("O") == "capital O")
        #expect(PasswordCharacters.describe("l") == "small L")
        #expect(PasswordCharacters.describe(" ") == "space")
        #expect(PasswordCharacters.describe("K") == "capital K")
        #expect(PasswordCharacters.describe("%") == nil)
    }
}
