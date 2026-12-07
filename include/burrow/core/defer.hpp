#pragma once

#include <utility>

namespace Burrow {

    // Runs fn when the scope ends, on every return path.
    // Used to wipe secrets without recalling clearBuffer before each return.
    template <typename Fn>
    class Defer {
    public:
        explicit Defer(Fn fn) noexcept : fn_{std::move(fn)} {}
        ~Defer() { fn_(); }

        Defer(const Defer&) = delete;
        Defer& operator=(const Defer&) = delete;

    private:
        Fn fn_;
    };

    // template <typename Fn>
    // Defer(Fn) -> Defer<Fn>;

} // namespace Burrow