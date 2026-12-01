#include <algorithm>
#include <array>
#include <charconv>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#ifdef _WIN32
#include <conio.h>
#include <io.h>
#include <windows.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

namespace {

using Byte = unsigned char;
using Salt = std::array<Byte, 16>;
using Nonce = std::array<Byte, 12>;
using Key = std::array<Byte, 32>;
using PasswordHash = std::array<Byte, 32>;

constexpr int kPbkdf2Iterations = 600000;
constexpr std::size_t kMaxDatabaseSize = 64 * 1024 * 1024;
constexpr std::size_t kMaxAccounts = 100000;
constexpr std::size_t kMaxNameLength = 100;
constexpr std::size_t kMaxPasswordLength = 1024;
constexpr char kDatabaseFile[] = "bank.db";
constexpr std::array<Byte, 8> kFileMagic = {'B', 'A', 'N', 'K', 'D', 'B', '0', '1'};

struct Account {
    std::uint64_t number = 0;
    std::string name;
    Salt passwordSalt{};
    PasswordHash passwordHash{};
    std::int64_t balanceCents = 0;
};

struct Database {
    Salt salt{};
    Key key{};
    std::vector<Account> accounts;

    ~Database() {
        OPENSSL_cleanse(key.data(), key.size());
    }

    Database() = default;
    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;
};

std::string openssl_error(const std::string& context) {
    return context + " (OpenSSL error " + std::to_string(ERR_get_error()) + ")";
}

void ensure_crypto(bool succeeded, const std::string& context) {
    if (!succeeded) {
        throw std::runtime_error(openssl_error(context));
    }
}

void generate_random(Byte* destination, std::size_t size) {
    if (size > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        throw std::runtime_error("Requested random data is too large.");
    }
    ensure_crypto(RAND_bytes(destination, static_cast<int>(size)) == 1,
                  "Could not generate cryptographic random data.");
}

Key derive_key(const std::string& passphrase, const Salt& salt) {
    if (passphrase.empty() || passphrase.size() > kMaxPasswordLength) {
        throw std::runtime_error("Passphrase length is invalid.");
    }

    Key key{};
    ensure_crypto(
        PKCS5_PBKDF2_HMAC(passphrase.data(), static_cast<int>(passphrase.size()),
                          salt.data(), static_cast<int>(salt.size()), kPbkdf2Iterations,
                          EVP_sha256(), static_cast<int>(key.size()), key.data()) == 1,
        "Could not derive an encryption key.");
    return key;
}

std::string read_line(const std::string& prompt) {
    std::cout << prompt;
    std::string value;
    if (!std::getline(std::cin, value)) {
        throw std::runtime_error("Input ended unexpectedly.");
    }
    return value;
}

std::string read_secret(const std::string& prompt) {
#ifdef _WIN32
    if (!_isatty(_fileno(stdin))) {
        throw std::runtime_error("Password input requires an interactive terminal.");
    }
#endif
    std::cout << prompt << std::flush;
    std::string value;

#ifdef _WIN32
    while (true) {
        const int character = _getch();
        if (character == EOF) {
            throw std::runtime_error("Could not read password from the terminal.");
        }
        if (character == '\r') {
            std::cout << '\n';
            break;
        }
        if (character == '\b') {
            if (!value.empty()) {
                value.pop_back();
            }
            continue;
        }
        if (character == 0 || character == 224) {
            static_cast<void>(_getch());
            continue;
        }
        if (character >= 32 && character <= 126 &&
            value.size() < kMaxPasswordLength) {
            value.push_back(static_cast<char>(character));
        }
    }
#else
    termios original{};
    if (tcgetattr(STDIN_FILENO, &original) != 0) {
        throw std::runtime_error("Could not disable password echo in this terminal.");
    }
    termios hidden = original;
    hidden.c_lflag &= static_cast<tcflag_t>(~ECHO);
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &hidden) != 0) {
        throw std::runtime_error("Could not disable password echo in this terminal.");
    }

    const bool readSucceeded = static_cast<bool>(std::getline(std::cin, value));
    const int restoreResult = tcsetattr(STDIN_FILENO, TCSAFLUSH, &original);
    std::cout << '\n';
    if (restoreResult != 0) {
        throw std::runtime_error("Could not restore terminal settings.");
    }
    if (!readSucceeded) {
        throw std::runtime_error("Input ended unexpectedly.");
    }
#endif

    return value;
}

std::uint64_t parse_account_number(const std::string& value) {
    std::uint64_t number = 0;
    const auto result =
        std::from_chars(value.data(), value.data() + value.size(), number);
    if (result.ec != std::errc{} || result.ptr != value.data() + value.size()) {
        throw std::runtime_error("Enter a valid account number.");
    }
    return number;
}

std::int64_t parse_amount_cents(const std::string& input) {
    if (input.empty() || input.front() == '-' || input.front() == '+') {
        throw std::runtime_error("Enter a positive amount with at most two decimals.");
    }

    const std::size_t decimal = input.find('.');
    if (decimal != std::string::npos && input.find('.', decimal + 1) != std::string::npos) {
        throw std::runtime_error("Enter a valid amount, for example 25.50.");
    }

    const std::string wholeText = input.substr(0, decimal);
    const std::string fractionalText =
        decimal == std::string::npos ? std::string{} : input.substr(decimal + 1);
    if (wholeText.empty() || fractionalText.size() > 2 ||
        (decimal != std::string::npos && fractionalText.empty())) {
        throw std::runtime_error("Enter a valid amount, for example 25.50.");
    }

    std::uint64_t whole = 0;
    const auto wholeResult = std::from_chars(
        wholeText.data(), wholeText.data() + wholeText.size(), whole);
    if (wholeResult.ec != std::errc{} ||
        wholeResult.ptr != wholeText.data() + wholeText.size()) {
        throw std::runtime_error("Enter a valid amount, for example 25.50.");
    }

    unsigned int fractional = 0;
    if (!fractionalText.empty()) {
        const auto fractionalResult =
            std::from_chars(fractionalText.data(),
                            fractionalText.data() + fractionalText.size(), fractional);
        if (fractionalResult.ec != std::errc{} ||
            fractionalResult.ptr != fractionalText.data() + fractionalText.size()) {
            throw std::runtime_error("Enter a valid amount, for example 25.50.");
        }
        if (fractionalText.size() == 1) {
            fractional *= 10;
        }
    }

    const auto maxCents =
        static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
    if (whole > (maxCents - fractional) / 100) {
        throw std::runtime_error("Amount is too large.");
    }

    const auto cents = static_cast<std::int64_t>(whole * 100 + fractional);
    if (cents <= 0) {
        throw std::runtime_error("Amount must be greater than zero.");
    }
    return cents;
}

void append_u32(std::vector<Byte>& output, std::uint32_t value) {
    for (int shift = 24; shift >= 0; shift -= 8) {
        output.push_back(static_cast<Byte>((value >> shift) & 0xff));
    }
}

void append_u64(std::vector<Byte>& output, std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        output.push_back(static_cast<Byte>((value >> shift) & 0xff));
    }
}

void append_string(std::vector<Byte>& output, const std::string& value) {
    if (value.size() > std::numeric_limits<std::uint32_t>::max()) {
        throw std::runtime_error("Customer name is too large.");
    }
    append_u32(output, static_cast<std::uint32_t>(value.size()));
    output.insert(output.end(), value.begin(), value.end());
}

class ByteReader {
public:
    explicit ByteReader(const std::vector<Byte>& bytes) : bytes_(bytes) {}

    std::uint32_t read_u32() {
        require(4);
        std::uint32_t value = 0;
        for (int i = 0; i < 4; ++i) {
            value = (value << 8) | bytes_[position_++];
        }
        return value;
    }

    std::uint64_t read_u64() {
        require(8);
        std::uint64_t value = 0;
        for (int i = 0; i < 8; ++i) {
            value = (value << 8) | bytes_[position_++];
        }
        return value;
    }

    std::string read_string(std::size_t maximumLength) {
        const auto length = read_u32();
        if (length > maximumLength) {
            throw std::runtime_error("Database contains an invalid customer name.");
        }
        require(length);
        std::string value(bytes_.begin() + static_cast<std::ptrdiff_t>(position_),
                          bytes_.begin() +
                              static_cast<std::ptrdiff_t>(position_ + length));
        position_ += length;
        return value;
    }

    Salt read_salt() {
        require(Salt{}.size());
        Salt salt{};
        std::copy_n(bytes_.begin() + static_cast<std::ptrdiff_t>(position_),
                    salt.size(), salt.begin());
        position_ += salt.size();
        return salt;
    }

    PasswordHash read_password_hash() {
        require(PasswordHash{}.size());
        PasswordHash hash{};
        std::copy_n(bytes_.begin() + static_cast<std::ptrdiff_t>(position_),
                    hash.size(), hash.begin());
        position_ += hash.size();
        return hash;
    }

    bool at_end() const {
        return position_ == bytes_.size();
    }

private:
    void require(std::size_t count) const {
        if (count > bytes_.size() - position_) {
            throw std::runtime_error("Database file is incomplete or damaged.");
        }
    }

    const std::vector<Byte>& bytes_;
    std::size_t position_ = 0;
};

std::vector<Byte> serialize_accounts(const std::vector<Account>& accounts) {
    if (accounts.size() > kMaxAccounts) {
        throw std::runtime_error("The account limit has been reached.");
    }

    std::vector<Byte> output;
    append_u32(output, static_cast<std::uint32_t>(accounts.size()));
    for (const auto& account : accounts) {
        append_u64(output, account.number);
        append_string(output, account.name);
        output.insert(output.end(), account.passwordSalt.begin(),
                      account.passwordSalt.end());
        output.insert(output.end(), account.passwordHash.begin(),
                      account.passwordHash.end());
        append_u64(output, static_cast<std::uint64_t>(account.balanceCents));
    }
    if (output.size() > kMaxDatabaseSize) {
        OPENSSL_cleanse(output.data(), output.size());
        throw std::runtime_error("The database is too large to save.");
    }
    return output;
}

std::vector<Account> deserialize_accounts(const std::vector<Byte>& plaintext) {
    ByteReader reader(plaintext);
    const std::uint32_t count = reader.read_u32();
    if (count > kMaxAccounts) {
        throw std::runtime_error("Database contains too many accounts.");
    }

    std::vector<Account> accounts;
    accounts.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
        Account account;
        account.number = reader.read_u64();
        account.name = reader.read_string(kMaxNameLength);
        account.passwordSalt = reader.read_salt();
        account.passwordHash = reader.read_password_hash();
        const std::uint64_t balance = reader.read_u64();
        if (balance >
            static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
            throw std::runtime_error("Database contains an invalid account balance.");
        }
        account.balanceCents = static_cast<std::int64_t>(balance);
        accounts.push_back(std::move(account));
    }
    if (!reader.at_end()) {
        throw std::runtime_error("Database contains unexpected trailing data.");
    }
    return accounts;
}

std::vector<Byte> encrypt_database(const Database& database) {
    auto plaintext = serialize_accounts(database.accounts);
    Nonce nonce{};
    generate_random(nonce.data(), nonce.size());

    std::vector<Byte> prefix;
    prefix.insert(prefix.end(), kFileMagic.begin(), kFileMagic.end());
    prefix.insert(prefix.end(), database.salt.begin(), database.salt.end());
    prefix.insert(prefix.end(), nonce.begin(), nonce.end());

    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> context(
        EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!context) {
        OPENSSL_cleanse(plaintext.data(), plaintext.size());
        throw std::runtime_error("Could not initialize database encryption.");
    }

    ensure_crypto(EVP_EncryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr,
                                     nullptr, nullptr) == 1,
                  "Could not initialize database encryption.");
    ensure_crypto(EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_IVLEN,
                                      static_cast<int>(nonce.size()), nullptr) == 1,
                  "Could not configure database encryption.");
    ensure_crypto(EVP_EncryptInit_ex(context.get(), nullptr, nullptr,
                                     database.key.data(), nonce.data()) == 1,
                  "Could not set the database encryption key.");

    int written = 0;
    ensure_crypto(EVP_EncryptUpdate(context.get(), nullptr, &written, prefix.data(),
                                    static_cast<int>(prefix.size())) == 1,
                  "Could not authenticate database metadata.");

    std::vector<Byte> ciphertext(plaintext.size() + EVP_MAX_BLOCK_LENGTH);
    int ciphertextLength = 0;
    ensure_crypto(EVP_EncryptUpdate(
                      context.get(), ciphertext.data(), &ciphertextLength,
                      plaintext.data(), static_cast<int>(plaintext.size())) == 1,
                  "Could not encrypt database records.");
    int finalLength = 0;
    ensure_crypto(EVP_EncryptFinal_ex(context.get(),
                                      ciphertext.data() + ciphertextLength,
                                      &finalLength) == 1,
                  "Could not finalize database encryption.");
    ciphertext.resize(static_cast<std::size_t>(ciphertextLength + finalLength));

    std::array<Byte, 16> tag{};
    ensure_crypto(EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_GET_TAG,
                                      static_cast<int>(tag.size()), tag.data()) == 1,
                  "Could not finalize database authentication.");

    std::vector<Byte> fileData;
    fileData.reserve(prefix.size() + tag.size() + ciphertext.size());
    fileData.insert(fileData.end(), prefix.begin(), prefix.end());
    fileData.insert(fileData.end(), tag.begin(), tag.end());
    fileData.insert(fileData.end(), ciphertext.begin(), ciphertext.end());

    OPENSSL_cleanse(plaintext.data(), plaintext.size());
    OPENSSL_cleanse(ciphertext.data(), ciphertext.size());
    return fileData;
}

std::vector<Byte> decrypt_database(const std::vector<Byte>& fileData,
                                   const Key& key,
                                   const Salt& expectedSalt) {
    constexpr std::size_t prefixSize = kFileMagic.size() + Salt{}.size() + Nonce{}.size();
    constexpr std::size_t tagSize = 16;
    if (fileData.size() < prefixSize + tagSize ||
        !std::equal(kFileMagic.begin(), kFileMagic.end(), fileData.begin())) {
        throw std::runtime_error("Database file has an invalid format.");
    }

    Salt fileSalt{};
    std::copy_n(fileData.begin() + static_cast<std::ptrdiff_t>(kFileMagic.size()),
                fileSalt.size(), fileSalt.begin());
    if (fileSalt != expectedSalt) {
        throw std::runtime_error("Database metadata is inconsistent.");
    }

    Nonce nonce{};
    std::copy_n(fileData.begin() +
                    static_cast<std::ptrdiff_t>(kFileMagic.size() + fileSalt.size()),
                nonce.size(), nonce.begin());
    const Byte* tag = fileData.data() + prefixSize;
    const Byte* ciphertext = fileData.data() + prefixSize + tagSize;
    const std::size_t ciphertextSize = fileData.size() - prefixSize - tagSize;
    if (ciphertextSize > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        throw std::runtime_error("Database file is too large.");
    }

    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> context(
        EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!context) {
        throw std::runtime_error("Could not initialize database decryption.");
    }
    ensure_crypto(EVP_DecryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr,
                                     nullptr, nullptr) == 1,
                  "Could not initialize database decryption.");
    ensure_crypto(EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_IVLEN,
                                      static_cast<int>(nonce.size()), nullptr) == 1,
                  "Could not configure database decryption.");
    ensure_crypto(EVP_DecryptInit_ex(context.get(), nullptr, nullptr, key.data(),
                                     nonce.data()) == 1,
                  "Could not set the database decryption key.");

    int written = 0;
    ensure_crypto(EVP_DecryptUpdate(context.get(), nullptr, &written, fileData.data(),
                                    static_cast<int>(prefixSize)) == 1,
                  "Could not authenticate database metadata.");

    std::vector<Byte> plaintext(ciphertextSize + EVP_MAX_BLOCK_LENGTH);
    int plaintextLength = 0;
    ensure_crypto(EVP_DecryptUpdate(
                      context.get(), plaintext.data(), &plaintextLength, ciphertext,
                      static_cast<int>(ciphertextSize)) == 1,
                  "Could not decrypt database records.");
    ensure_crypto(EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_TAG,
                                      static_cast<int>(tagSize),
                                      const_cast<Byte*>(tag)) == 1,
                  "Could not verify database authentication.");
    int finalLength = 0;
    if (EVP_DecryptFinal_ex(context.get(), plaintext.data() + plaintextLength,
                            &finalLength) != 1) {
        OPENSSL_cleanse(plaintext.data(), plaintext.size());
        throw std::runtime_error(
            "Could not unlock database: passphrase is incorrect or the file was changed.");
    }
    plaintext.resize(static_cast<std::size_t>(plaintextLength + finalLength));
    return plaintext;
}

std::vector<Byte> read_file(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    if (!input) {
        throw std::runtime_error("Could not open database file: " + path.string());
    }
    const auto end = input.tellg();
    const auto fileSize = static_cast<std::streamoff>(end);
    if (fileSize < 0 || static_cast<std::uint64_t>(fileSize) > kMaxDatabaseSize) {
        throw std::runtime_error("Database file is too large or could not be read.");
    }
    std::vector<Byte> data(static_cast<std::size_t>(fileSize));
    input.seekg(0, std::ios::beg);
    if (!data.empty() &&
        !input.read(reinterpret_cast<char*>(data.data()),
                    static_cast<std::streamsize>(data.size()))) {
        throw std::runtime_error("Could not read the complete database file.");
    }
    return data;
}

void atomic_replace(const std::filesystem::path& temporary,
                    const std::filesystem::path& destination) {
#ifdef _WIN32
    if (!MoveFileExW(temporary.c_str(), destination.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        throw std::runtime_error("Could not safely replace the database file (Windows error " +
                                 std::to_string(GetLastError()) + ").");
    }
#else
    std::error_code error;
    std::filesystem::rename(temporary, destination, error);
    if (error) {
        throw std::runtime_error("Could not safely replace the database file: " +
                                 error.message());
    }
#endif
}

void save_database(const Database& database,
                   const std::filesystem::path& path) {
    auto encrypted = encrypt_database(database);
    std::filesystem::path temporary = path;
    temporary += ".tmp";

    {
        std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
        if (!output) {
            OPENSSL_cleanse(encrypted.data(), encrypted.size());
            throw std::runtime_error("Could not create temporary database file.");
        }
        output.write(reinterpret_cast<const char*>(encrypted.data()),
                     static_cast<std::streamsize>(encrypted.size()));
        output.flush();
        if (!output) {
            OPENSSL_cleanse(encrypted.data(), encrypted.size());
            throw std::runtime_error("Could not write the complete database file.");
        }
    }
    OPENSSL_cleanse(encrypted.data(), encrypted.size());

    try {
        atomic_replace(temporary, path);
    } catch (...) {
        std::error_code ignored;
        std::filesystem::remove(temporary, ignored);
        throw;
    }
}

std::unique_ptr<Database> open_database(const std::filesystem::path& path) {
    auto database = std::make_unique<Database>();
    if (!std::filesystem::exists(path)) {
        std::cout << "No database found. Creating a new encrypted database.\n";
        while (true) {
            std::string first = read_secret("Create database passphrase (12+ characters): ");
            if (first.size() < 12 || first.size() > kMaxPasswordLength) {
                OPENSSL_cleanse(first.data(), first.size());
                std::cout << "Passphrase must be between 12 and "
                          << kMaxPasswordLength << " characters.\n";
                continue;
            }
            std::string second = read_secret("Confirm database passphrase: ");
            const bool matches = first == second;
            OPENSSL_cleanse(second.data(), second.size());
            if (!matches) {
                OPENSSL_cleanse(first.data(), first.size());
                std::cout << "Passphrases did not match. Try again.\n";
                continue;
            }

            generate_random(database->salt.data(), database->salt.size());
            database->key = derive_key(first, database->salt);
            OPENSSL_cleanse(first.data(), first.size());
            save_database(*database, path);
            return database;
        }
    }

    auto fileData = read_file(path);
    if (fileData.size() < kFileMagic.size() + Salt{}.size() + Nonce{}.size() + 16 ||
        !std::equal(kFileMagic.begin(), kFileMagic.end(), fileData.begin())) {
        throw std::runtime_error("Database file has an invalid format.");
    }
    std::copy_n(fileData.begin() + static_cast<std::ptrdiff_t>(kFileMagic.size()),
                database->salt.size(), database->salt.begin());

    std::string passphrase = read_secret("Database passphrase: ");
    database->key = derive_key(passphrase, database->salt);
    OPENSSL_cleanse(passphrase.data(), passphrase.size());

    auto plaintext = decrypt_database(fileData, database->key, database->salt);
    OPENSSL_cleanse(fileData.data(), fileData.size());
    try {
        database->accounts = deserialize_accounts(plaintext);
    } catch (...) {
        OPENSSL_cleanse(plaintext.data(), plaintext.size());
        throw;
    }
    OPENSSL_cleanse(plaintext.data(), plaintext.size());
    return database;
}

Account* find_account(Database& database, std::uint64_t number) {
    const auto found = std::find_if(
        database.accounts.begin(), database.accounts.end(),
        [number](const Account& account) { return account.number == number; });
    return found == database.accounts.end() ? nullptr : &*found;
}

const Account* find_account(const Database& database, std::uint64_t number) {
    const auto found = std::find_if(
        database.accounts.begin(), database.accounts.end(),
        [number](const Account& account) { return account.number == number; });
    return found == database.accounts.end() ? nullptr : &*found;
}

bool authenticate(Account& account) {
    std::string password = read_secret("Account password: ");
    if (password.empty() || password.size() > kMaxPasswordLength) {
        OPENSSL_cleanse(password.data(), password.size());
        return false;
    }

    PasswordHash candidate{};
    const bool derived =
        PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                          account.passwordSalt.data(),
                          static_cast<int>(account.passwordSalt.size()),
                          kPbkdf2Iterations, EVP_sha256(),
                          static_cast<int>(candidate.size()), candidate.data()) == 1;
    OPENSSL_cleanse(password.data(), password.size());
    if (!derived) {
        throw std::runtime_error(openssl_error("Could not verify account password."));
    }
    const bool matches =
        CRYPTO_memcmp(candidate.data(), account.passwordHash.data(),
                      candidate.size()) == 0;
    OPENSSL_cleanse(candidate.data(), candidate.size());
    return matches;
}

Account& require_authenticated_account(Database& database) {
    const auto number = parse_account_number(read_line("Account number: "));
    Account* account = find_account(database, number);
    if (account == nullptr || !authenticate(*account)) {
        throw std::runtime_error("Account number or password is incorrect.");
    }
    return *account;
}

void print_balance(std::int64_t cents) {
    std::cout << "Balance: " << cents / 100 << '.'
              << std::setw(2) << std::setfill('0') << cents % 100
              << std::setfill(' ') << " units\n";
}

std::uint64_t create_account_number(const Database& database) {
    while (true) {
        std::uint64_t randomValue = 0;
        generate_random(reinterpret_cast<Byte*>(&randomValue), sizeof(randomValue));
        const std::uint64_t number = 1000000000ULL + randomValue % 9000000000ULL;
        if (find_account(database, number) == nullptr) {
            return number;
        }
    }
}

void create_account(Database& database, const std::filesystem::path& path) {
    if (database.accounts.size() >= kMaxAccounts) {
        throw std::runtime_error("The account limit has been reached.");
    }

    std::string name = read_line("Customer name: ");
    if (name.empty() || name.size() > kMaxNameLength ||
        std::all_of(name.begin(), name.end(),
                    [](unsigned char ch) { return std::isspace(ch) != 0; })) {
        throw std::runtime_error("Customer name must contain 1 to 100 characters.");
    }

    std::string password = read_secret("Set account password (8+ characters): ");
    if (password.size() < 8 || password.size() > kMaxPasswordLength) {
        OPENSSL_cleanse(password.data(), password.size());
        throw std::runtime_error("Account password must be between 8 and 1024 characters.");
    }
    std::string confirmation = read_secret("Confirm account password: ");
    const bool matches = password == confirmation;
    OPENSSL_cleanse(confirmation.data(), confirmation.size());
    if (!matches) {
        OPENSSL_cleanse(password.data(), password.size());
        throw std::runtime_error("Passwords did not match.");
    }

    Account account;
    account.number = create_account_number(database);
    account.name = std::move(name);
    generate_random(account.passwordSalt.data(), account.passwordSalt.size());
    if (PKCS5_PBKDF2_HMAC(
            password.data(), static_cast<int>(password.size()),
            account.passwordSalt.data(), static_cast<int>(account.passwordSalt.size()),
            kPbkdf2Iterations, EVP_sha256(),
            static_cast<int>(account.passwordHash.size()),
            account.passwordHash.data()) != 1) {
        OPENSSL_cleanse(password.data(), password.size());
        throw std::runtime_error(openssl_error("Could not secure account password."));
    }
    OPENSSL_cleanse(password.data(), password.size());

    database.accounts.push_back(std::move(account));
    try {
        save_database(database, path);
    } catch (...) {
        database.accounts.pop_back();
        throw;
    }
    std::cout << "Account created. Account number: "
              << database.accounts.back().number << '\n';
}

void deposit(Database& database, const std::filesystem::path& path) {
    Account& account = require_authenticated_account(database);
    const std::int64_t amount = parse_amount_cents(read_line("Deposit amount: "));
    if (amount > std::numeric_limits<std::int64_t>::max() - account.balanceCents) {
        throw std::runtime_error("Deposit would exceed the maximum balance.");
    }
    account.balanceCents += amount;
    try {
        save_database(database, path);
    } catch (...) {
        account.balanceCents -= amount;
        throw;
    }
    std::cout << "Deposit completed.\n";
    print_balance(account.balanceCents);
}

void withdraw(Database& database, const std::filesystem::path& path) {
    Account& account = require_authenticated_account(database);
    const std::int64_t amount = parse_amount_cents(read_line("Withdrawal amount: "));
    if (amount > account.balanceCents) {
        throw std::runtime_error("Insufficient funds.");
    }
    account.balanceCents -= amount;
    try {
        save_database(database, path);
    } catch (...) {
        account.balanceCents += amount;
        throw;
    }
    std::cout << "Withdrawal completed.\n";
    print_balance(account.balanceCents);
}

void check_balance(Database& database) {
    Account& account = require_authenticated_account(database);
    print_balance(account.balanceCents);
}

void run(Database& database, const std::filesystem::path& path) {
    while (true) {
        std::cout << "\n=== Bank Management ===\n"
                  << "1. Create account\n"
                  << "2. Deposit\n"
                  << "3. Withdraw\n"
                  << "4. Check balance\n"
                  << "5. Exit\n";
        const std::string choice = read_line("Choose an option: ");
        try {
            if (choice == "1") {
                create_account(database, path);
            } else if (choice == "2") {
                deposit(database, path);
            } else if (choice == "3") {
                withdraw(database, path);
            } else if (choice == "4") {
                check_balance(database);
            } else if (choice == "5") {
                return;
            } else {
                std::cout << "Choose a number from 1 to 5.\n";
            }
        } catch (const std::exception& error) {
            std::cout << "Operation failed: " << error.what() << '\n';
        }
    }
}

}  // namespace

int main() {
    std::cout << "Educational local banking simulator. Do not use for real funds or "
                 "customer data.\n";
    try {
        const std::filesystem::path path(kDatabaseFile);
        auto database = open_database(path);
        run(*database, path);
        std::cout << "Goodbye.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Fatal error: " << error.what() << '\n';
        return 1;
    }
}
