#include "ct111admissionepoch.h"

#include <cassert>
#include <cstdlib>
#include <string>
#include <unistd.h>

int main()
{
    char directory[] = "/tmp/ct111-attempt-identity-XXXXXX";
    assert(mkdtemp(directory) != nullptr);
    const std::string lockPath = std::string(directory) + "/owner.lock";
    {
        ct111admission::EpochLock owner;
        owner.Acquire(lockPath);
        assert(owner.IsHeld());
        const auto first = owner.NewAttemptIdentity();
        const auto second = owner.NewAttemptIdentity();
        assert(first.generation == 1);
        assert(second.generation == 2);
        assert(first.id != second.id);
        assert(ct111admission::EpochLock::Hex(first.id).size() == 32);
        assert(ct111admission::EpochLock::Hex(second.id).size() == 32);
    }
    assert(unlink(lockPath.c_str()) == 0);
    assert(rmdir(directory) == 0);
    return 0;
}
