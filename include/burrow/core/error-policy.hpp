#pragma once

#include <burrow/crypto/error.hpp>
#include <burrow/net/error.hpp>
#include <burrow/protocol/error.hpp>
#include <burrow/session/error.hpp>

#include <system_error>

namespace Burrow
{

    // A bad packet drop it, keep running.
    [[nodiscard]] inline bool isPacketError(std::error_code ec) noexcept
    {
        if (ec.category() == Net::category())
        {
            switch (static_cast<Net::Error>(ec.value()))
            {
            case Net::Error::InvalidAddress:
            case Net::Error::InvalidPacketSize:
            case Net::Error::InvalidIPVersion:
            case Net::Error::InvalidIPHeaderLength:
            case Net::Error::InvalidIPTotalLength:
            case Net::Error::InvalidIPTTL:
            case Net::Error::InvalidIPChecksum:
            case Net::Error::SpoofedIpAddress:
            case Net::Error::WrongDestinationAddress:
            case Net::Error::UnknownDestination:
            case Net::Error::PacketTooLarge:
            case Net::Error::Exhausted:
                return true;
            default:
                return false; 
            }
        }
        return ec.category() == Session::category() ||
               ec.category() == Protocol::category() ||
               ec.category() == Crypto::category();
    }

    // The loop may keep going: a bad packet, or a temporary system error.
    [[nodiscard]] inline bool isRecoverable(std::error_code ec) noexcept
    {
        if (isPacketError(ec))
            return true;
        if (ec.category() != std::system_category() && ec.category() != std::generic_category())
            return false;
        switch (ec.value())
        {
        case EAGAIN:       // no data yet / buffer full
        case EINTR:        // interrupted by a signal
        case ENOBUFS:      // kernel out of buffer space for now
        case ENOMEM:       // temporary memory pressure
        case ECONNREFUSED: // peer not listening
        case EHOSTUNREACH: // peer unreachable right now
        case ENETUNREACH:  // no route right now
        case EMSGSIZE:     // one packet too big, drop it
        case ECANCELED:    // request cancelled, e.g. during shutdown
            return true;
        default: // broken fd or device: retrying won't help
            return false;
        }
    }
    // we should warining even though the packet is dropped.
    [[nodiscard]] inline bool isNotable(std::error_code ec) noexcept
    {
        if (ec.category() == Net::category())
            return static_cast<Net::Error>(ec.value()) == Net::Error::SpoofedIpAddress;

        if (ec.category() == Session::category())
        {
            switch (static_cast<Session::Error>(ec.value())){
            case Session::Error::ClockSkew:
            case Session::Error::HandshakeReplayed:
            case Session::Error::BadEphemeralKey:
            case Session::Error::UnsupportedCipher:
                return true;
            default:
                return false;
            }
        }
        return false;
    }
}