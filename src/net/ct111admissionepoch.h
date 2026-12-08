#ifndef POKERTH_CT111_ADMISSION_EPOCH_H
#define POKERTH_CT111_ADMISSION_EPOCH_H

#include <openssl/rand.h>
#include <array>
#include <cerrno>
#include <fcntl.h>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <sys/un.h>
#include <poll.h>
#include <endian.h>
#include <unistd.h>
#include <cstring>
#include <cstdint>
#include <chrono>
#include <mutex>

namespace ct111admission {

// Server-owned lifetime lock. Never unlink the file: contenders must lock
// the same inode. The random epoch is process memory, not an auth credential.
class EpochLock
{
public:
    EpochLock() : m_fd(-1), m_epoch{}, m_claimId{},
                  m_nextAttemptGeneration(0), m_nextRequestSequence(1) {}
    ~EpochLock() { Release(); }
    EpochLock(const EpochLock &) = delete;
    EpochLock &operator=(const EpochLock &) = delete;

    void Acquire(const std::string &path)
    {
        if (m_fd >= 0 || path.empty() || path.size() >= 4096)
            throw std::runtime_error("invalid admission epoch lock path");
        const std::string::size_type slash = path.find_last_of('/');
        const std::string parent = slash == std::string::npos
                ? "." : (slash == 0 ? "/" : path.substr(0, slash));
        struct stat parentInfo;
        if (stat(parent.c_str(), &parentInfo) != 0 || !S_ISDIR(parentInfo.st_mode)
                || (parentInfo.st_uid != geteuid() && parentInfo.st_uid != 0)
                || (parentInfo.st_mode & 0022) != 0)
            throw std::runtime_error("unsafe admission epoch lock directory");

        const int fd = open(path.c_str(), O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd < 0)
            throw std::runtime_error("could not open admission epoch lock");
        struct stat lockInfo;
        if (fstat(fd, &lockInfo) != 0 || !S_ISREG(lockInfo.st_mode)
                || lockInfo.st_uid != geteuid() || (lockInfo.st_mode & 0077) != 0
                || lockInfo.st_nlink != 1) {
            close(fd);
            throw std::runtime_error("unsafe admission epoch lock file");
        }
        if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
            close(fd);
            throw std::runtime_error("another server owns the admission epoch lock");
        }
        if (RAND_bytes(m_epoch.data(), static_cast<int>(m_epoch.size())) != 1
                || RAND_bytes(m_claimId.data(), static_cast<int>(m_claimId.size())) != 1) {
            close(fd);
            throw std::runtime_error("could not generate admission claim identifiers");
        }
        m_fd = fd;
    }

    std::string EpochHex() const
    {
        if (m_fd < 0)
            throw std::logic_error("admission epoch lock is not held");
        std::ostringstream out;
        out << std::hex << std::setfill('0');
        for (unsigned char byte : m_epoch)
            out << std::setw(2) << static_cast<unsigned>(byte);
        return out.str();
    }


    bool IsHeld() const { return m_fd >= 0; }

    struct AttemptIdentity {
        std::array<unsigned char, 16> id;
        std::uint64_t generation;
    };

    AttemptIdentity NewAttemptIdentity()
    {
        if (m_fd < 0)
            throw std::logic_error("admission epoch lock is not held");
        AttemptIdentity identity{};
        if (RAND_bytes(identity.id.data(), static_cast<int>(identity.id.size())) != 1)
            throw std::runtime_error("could not generate attempt identifier");
        std::lock_guard<std::mutex> guard(m_identityMutex);
        if (m_nextAttemptGeneration == UINT64_MAX)
            throw std::overflow_error("attempt generation exhausted for owner epoch");
        identity.generation = ++m_nextAttemptGeneration;
        return identity;
    }

    std::string NewSessionIdentity() const
    {
        if (m_fd < 0)
            throw std::logic_error("admission epoch lock is not held");
        std::array<unsigned char, 16> identity{};
        if (RAND_bytes(identity.data(), static_cast<int>(identity.size())) != 1)
            throw std::runtime_error("could not generate session identity");
        return Hex(identity);
    }

    std::string SendAttemptOperationV2(
            const std::string &socketPath, const std::string &audience,
            const std::string &operation, int expectedAdapterUid,
            std::uint64_t ownerGeneration, const AttemptIdentity &attempt,
            const std::string &ticket, unsigned expectedVersion,
            std::chrono::milliseconds budget, std::string &requestId,
            const std::string &sessionIdentity = std::string()) const
    {
        if (m_fd < 0 || ownerGeneration == 0 || attempt.generation == 0
                || audience.empty() || audience.size() > 128 || expectedAdapterUid < 0
                || socketPath.empty() || socketPath.size() >= sizeof(sockaddr_un{}.sun_path)
                || budget.count() <= 0)
            throw std::runtime_error("invalid attempt IPC configuration");
        if (operation != "register_attempt" && operation != "redeem_attempt"
                && operation != "cancel_attempt" && operation != "activate_attempt"
                && operation != "close_attempt" && operation != "query_attempt")
            throw std::runtime_error("invalid attempt IPC operation");
        if ((operation == "redeem_attempt" && ticket.size() != 43)
                || (operation != "redeem_attempt" && !ticket.empty())
                || (operation == "cancel_attempt" && expectedVersion > 1)
                || ((operation == "activate_attempt" || operation == "close_attempt")
                    != (sessionIdentity.size() == 32))
                || ((operation != "activate_attempt" && operation != "close_attempt")
                    && !sessionIdentity.empty()))
            throw std::runtime_error("invalid attempt IPC values");
        for (unsigned char c : sessionIdentity) {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
                throw std::runtime_error("invalid attempt session identity");
        }
        for (unsigned char c : audience) {
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == ':' || c == '-'))
                throw std::runtime_error("invalid attempt IPC audience");
        }
        for (unsigned char c : ticket) {
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9') || c == '_' || c == '-'))
                throw std::runtime_error("invalid attempt IPC ticket");
        }
        {
            std::lock_guard<std::mutex> guard(m_identityMutex);
            if (m_nextRequestSequence == UINT64_MAX)
                throw std::overflow_error("attempt IPC request sequence exhausted");
            requestId = std::to_string(static_cast<long long>(getpid())) + "-"
                + std::to_string(++m_nextRequestSequence);
        }
        std::string payload = std::string("{\"version\":2,\"operation\":\"")
            + operation + "\",\"request_id\":\"" + requestId
            + "\",\"audience\":\"" + audience
            + "\",\"process_epoch\":\"" + Hex(m_epoch)
            + "\",\"owner_generation\":" + std::to_string(ownerGeneration)
            + ",\"attempt_id\":\"" + Hex(attempt.id)
            + "\",\"attempt_generation\":" + std::to_string(attempt.generation);
        if (operation == "redeem_attempt")
            payload += ",\"ticket\":\"" + ticket + "\"";
        else if (operation == "cancel_attempt")
            payload += ",\"expected_version\":" + std::to_string(expectedVersion);
        else if (operation == "activate_attempt" || operation == "close_attempt")
            payload += ",\"session_identity\":\"" + sessionIdentity + "\"";
        payload += "}";
        if (payload.size() > 4096)
            throw std::runtime_error("attempt IPC request exceeds limit");
        const std::uint32_t networkLength = htonl(static_cast<std::uint32_t>(payload.size()));
        std::string frame(reinterpret_cast<const char *>(&networkLength), sizeof(networkLength));
        frame += payload;
        const int proof = open(("/proc/self/fd/" + std::to_string(m_fd)).c_str(), O_PATH | O_CLOEXEC);
        if (proof < 0)
            throw std::runtime_error("O_PATH attempt proof unavailable");
        struct stat lockedInfo, proofInfo;
        if (fstat(m_fd, &lockedInfo) != 0 || fstat(proof, &proofInfo) != 0
                || lockedInfo.st_dev != proofInfo.st_dev || lockedInfo.st_ino != proofInfo.st_ino) {
            close(proof);
            throw std::runtime_error("O_PATH attempt proof inode mismatch");
        }
        const auto deadline = std::chrono::steady_clock::now() + budget;
        try {
            std::string response = SendAttemptFrame(
                socketPath, frame, proof, expectedAdapterUid, deadline);
            close(proof);
            return response;
        } catch (...) {
            close(proof);
            throw;
        }
    }

    std::uint64_t ClaimOwnerV2(
            const std::string &socketPath, const std::string &audience,
            int expectedAdapterUid,
            std::chrono::milliseconds budget = std::chrono::milliseconds(2000)) const
    {
        if (m_fd < 0 || socketPath.empty() || socketPath.size() >= sizeof(sockaddr_un{}.sun_path)
                || audience.empty() || audience.size() > 128
                || expectedAdapterUid < 0 || budget.count() <= 0)
            throw std::runtime_error("invalid owner claim configuration");
        for (unsigned char c : audience) {
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == ':' || c == '-'))
                throw std::runtime_error("invalid owner claim audience");
        }
        const std::string requestId = std::to_string(static_cast<long long>(getpid())) + "-1";
        const std::string payload = std::string("{\"version\":2,\"operation\":\"claim_owner\",")
            + "\"request_id\":\"" + requestId + "\",\"audience\":\"" + audience
            + "\",\"process_epoch\":\"" + Hex(m_epoch) + "\",\"claim_id\":\""
            + Hex(m_claimId) + "\"}";
        const std::uint32_t length = htonl(static_cast<std::uint32_t>(payload.size()));
        std::string frame(reinterpret_cast<const char *>(&length), sizeof(length));
        frame += payload;

        const int proof = open(("/proc/self/fd/" + std::to_string(m_fd)).c_str(), O_PATH | O_CLOEXEC);
        if (proof < 0)
            throw std::runtime_error("O_PATH owner proof unavailable");
        struct stat lockedInfo, proofInfo;
        if (fstat(m_fd, &lockedInfo) != 0 || fstat(proof, &proofInfo) != 0
                || lockedInfo.st_dev != proofInfo.st_dev || lockedInfo.st_ino != proofInfo.st_ino) {
            close(proof);
            throw std::runtime_error("O_PATH owner proof inode mismatch");
        }
        const auto deadline = std::chrono::steady_clock::now() + budget;
        try {
            for (int attempt = 0; attempt < 2; ++attempt) {
                try {
                    const std::uint64_t generation =
                        SendClaim(socketPath, frame, proof, expectedAdapterUid, deadline);
                    if (generation != 0) { close(proof); return generation; }
                } catch (...) {
                    if (attempt == 1) throw;
                }
            }
        } catch (...) { close(proof); throw; }
        close(proof);
        throw std::runtime_error("owner claim was not acknowledged");
    }

    static std::string Hex(const std::array<unsigned char, 16> &bytes)
    {
        std::ostringstream out;
        out << std::hex << std::setfill('0');
        for (unsigned char byte : bytes) out << std::setw(2) << static_cast<unsigned>(byte);
        return out.str();
    }

    static bool WaitFd(int fd, short events, std::chrono::steady_clock::time_point deadline)
    {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline)
            return false;
        auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        if (remaining < 1)
            remaining = 1;
        const int timeoutMs = remaining > 2147483647LL ? 2147483647 : static_cast<int>(remaining);
        pollfd descriptor = {fd, events, 0};
        int result;
        do { result = poll(&descriptor, 1, timeoutMs); } while (result < 0 && errno == EINTR);
        return result > 0 && (descriptor.revents & (events | POLLERR | POLLHUP)) != 0;
    }

    static std::uint64_t SendClaim(const std::string &path, const std::string &frame,
                                   int proof, int expectedAdapterUid,
                                   std::chrono::steady_clock::time_point deadline)
    {
        const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd < 0) throw std::runtime_error("owner claim socket unavailable");
        try {
            sockaddr_un address{};
            address.sun_family = AF_UNIX;
            std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
            if (connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0) {
                if ((errno != EINPROGRESS && errno != EAGAIN)
                        || !WaitFd(fd, POLLOUT, deadline))
                    throw std::runtime_error("owner claim connect failed");
                int error = 0; socklen_t errorSize = sizeof(error);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &errorSize) != 0 || error != 0)
                    throw std::runtime_error("owner claim connect failed");
            }
            struct ucred peerCredentials{};
            socklen_t credentialSize = sizeof(peerCredentials);
            if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED,
                           &peerCredentials, &credentialSize) != 0
                    || credentialSize != sizeof(peerCredentials)
                    || peerCredentials.uid != static_cast<uid_t>(expectedAdapterUid))
                throw std::runtime_error("owner claim adapter peer rejected");
            iovec iov = {const_cast<char *>(frame.data()), frame.size()};
            char control[CMSG_SPACE(sizeof(int))]{};
            msghdr message{};
            message.msg_iov = &iov; message.msg_iovlen = 1;
            message.msg_control = control; message.msg_controllen = sizeof(control);
            cmsghdr *cmsg = CMSG_FIRSTHDR(&message);
            cmsg->cmsg_level = SOL_SOCKET; cmsg->cmsg_type = SCM_RIGHTS;
            cmsg->cmsg_len = CMSG_LEN(sizeof(int));
            std::memcpy(CMSG_DATA(cmsg), &proof, sizeof(proof));
            ssize_t sent;
            for (;;) {
                sent = sendmsg(fd, &message, MSG_NOSIGNAL);
                if (sent >= 0)
                    break;
                if (errno == EINTR)
                    continue;
                if ((errno == EAGAIN || errno == EWOULDBLOCK)
                        && WaitFd(fd, POLLOUT, deadline))
                    continue;
                throw std::runtime_error("owner claim send failed");
            }
            if (sent <= 0)
                throw std::runtime_error("owner claim send failed");
            std::size_t offset = static_cast<std::size_t>(sent);
            while (offset < frame.size()) {
                if (!WaitFd(fd, POLLOUT, deadline)) throw std::runtime_error("owner claim send timeout");
                ssize_t n = send(fd, frame.data() + offset, frame.size() - offset, MSG_NOSIGNAL);
                if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
                if (n <= 0) throw std::runtime_error("owner claim send failed");
                offset += static_cast<std::size_t>(n);
            }
            shutdown(fd, SHUT_WR);
            unsigned char response[14]; std::size_t received = 0;
            while (received < sizeof(response)) {
                if (!WaitFd(fd, POLLIN, deadline)) throw std::runtime_error("owner claim response timeout");
                ssize_t n = recv(fd, response + received, sizeof(response) - received, 0);
                if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
                if (n <= 0) throw std::runtime_error("owner claim response truncated");
                received += static_cast<std::size_t>(n);
            }
            std::uint32_t bodySize; std::memcpy(&bodySize, response, sizeof(bodySize));
            if (ntohl(bodySize) != 10 || response[4] != 2 || response[5] != 0)
                throw std::runtime_error("owner claim rejected");
            std::uint64_t generation; std::memcpy(&generation, response + 6, sizeof(generation));
            if (!WaitFd(fd, POLLIN, deadline))
                throw std::runtime_error("owner claim response terminator timeout");
            char trailing = 0;
            if (recv(fd, &trailing, 1, 0) != 0)
                throw std::runtime_error("owner claim response has trailing bytes");
            close(fd);
            return be64toh(generation);
        } catch (...) { close(fd); throw; }
    }


    static std::string SendAttemptFrame(
            const std::string &path, const std::string &frame, int proof,
            int expectedAdapterUid, std::chrono::steady_clock::time_point deadline)
    {
        const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd < 0) throw std::runtime_error("attempt IPC socket unavailable");
        try {
            sockaddr_un address{};
            address.sun_family = AF_UNIX;
            std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
            if (connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0) {
                if ((errno != EINPROGRESS && errno != EAGAIN)
                        || !WaitFd(fd, POLLOUT, deadline))
                    throw std::runtime_error("attempt IPC connect failed");
                int error = 0; socklen_t errorSize = sizeof(error);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &errorSize) != 0 || error != 0)
                    throw std::runtime_error("attempt IPC connect failed");
            }
            struct ucred peerCredentials{};
            socklen_t credentialSize = sizeof(peerCredentials);
            if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED,
                           &peerCredentials, &credentialSize) != 0
                    || credentialSize != sizeof(peerCredentials)
                    || peerCredentials.uid != static_cast<uid_t>(expectedAdapterUid))
                throw std::runtime_error("attempt IPC adapter peer rejected");
            iovec iov = {const_cast<char *>(frame.data()), frame.size()};
            char control[CMSG_SPACE(sizeof(int))]{};
            msghdr message{};
            message.msg_iov = &iov; message.msg_iovlen = 1;
            message.msg_control = control; message.msg_controllen = sizeof(control);
            cmsghdr *cmsg = CMSG_FIRSTHDR(&message);
            cmsg->cmsg_level = SOL_SOCKET; cmsg->cmsg_type = SCM_RIGHTS;
            cmsg->cmsg_len = CMSG_LEN(sizeof(int));
            std::memcpy(CMSG_DATA(cmsg), &proof, sizeof(proof));
            ssize_t sent;
            for (;;) {
                sent = sendmsg(fd, &message, MSG_NOSIGNAL);
                if (sent >= 0) break;
                if (errno == EINTR) continue;
                if ((errno == EAGAIN || errno == EWOULDBLOCK) && WaitFd(fd, POLLOUT, deadline))
                    continue;
                throw std::runtime_error("attempt IPC send failed");
            }
            if (sent <= 0) throw std::runtime_error("attempt IPC send failed");
            std::size_t offset = static_cast<std::size_t>(sent);
            while (offset < frame.size()) {
                if (!WaitFd(fd, POLLOUT, deadline))
                    throw std::runtime_error("attempt IPC send timeout");
                ssize_t n = send(fd, frame.data() + offset, frame.size() - offset, MSG_NOSIGNAL);
                if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
                if (n <= 0) throw std::runtime_error("attempt IPC send failed");
                offset += static_cast<std::size_t>(n);
            }
            shutdown(fd, SHUT_WR);
            std::uint32_t responseLength = 0;
            std::size_t received = 0;
            while (received < sizeof(responseLength)) {
                if (!WaitFd(fd, POLLIN, deadline))
                    throw std::runtime_error("attempt IPC response timeout");
                ssize_t n = recv(fd, reinterpret_cast<char *>(&responseLength) + received,
                                 sizeof(responseLength) - received, 0);
                if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
                if (n <= 0) throw std::runtime_error("attempt IPC response truncated");
                received += static_cast<std::size_t>(n);
            }
            responseLength = ntohl(responseLength);
            if (responseLength == 0 || responseLength > 1024)
                throw std::runtime_error("attempt IPC response length invalid");
            std::string response(responseLength, '\0');
            received = 0;
            while (received < response.size()) {
                if (!WaitFd(fd, POLLIN, deadline))
                    throw std::runtime_error("attempt IPC response body timeout");
                ssize_t n = recv(fd, &response[received], response.size() - received, 0);
                if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
                if (n <= 0) throw std::runtime_error("attempt IPC response body truncated");
                received += static_cast<std::size_t>(n);
            }
            if (!WaitFd(fd, POLLIN, deadline))
                throw std::runtime_error("attempt IPC response terminator timeout");
            char trailing = 0;
            if (recv(fd, &trailing, 1, 0) != 0)
                throw std::runtime_error("attempt IPC response has trailing bytes");
            close(fd);
            return response;
        } catch (...) { close(fd); throw; }
    }

    void Release()
    {
        if (m_fd >= 0) {
            close(m_fd);
            m_fd = -1;
            m_epoch.fill(0);
            m_claimId.fill(0);
        }
    }

private:
    int m_fd;
    std::array<unsigned char, 16> m_epoch;
    std::array<unsigned char, 16> m_claimId;
    mutable std::mutex m_identityMutex;
    std::uint64_t m_nextAttemptGeneration;
    mutable std::uint64_t m_nextRequestSequence;
};

} // namespace ct111admission
#endif
