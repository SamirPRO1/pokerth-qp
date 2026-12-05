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
#include <unistd.h>

namespace ct111admission {

// Server-owned lifetime lock. Never unlink the file: contenders must lock
// the same inode. The random epoch is process memory, not an auth credential.
class EpochLock
{
public:
    EpochLock() : m_fd(-1), m_epoch{} {}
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
        if (RAND_bytes(m_epoch.data(), static_cast<int>(m_epoch.size())) != 1) {
            close(fd);
            throw std::runtime_error("could not generate admission process epoch");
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

    void Release()
    {
        if (m_fd >= 0) {
            close(m_fd);
            m_fd = -1;
            m_epoch.fill(0);
        }
    }

private:
    int m_fd;
    std::array<unsigned char, 16> m_epoch;
};

} // namespace ct111admission
#endif
