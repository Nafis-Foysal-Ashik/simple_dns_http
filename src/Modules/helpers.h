#ifndef MODULES_HELPERS_H_
#define MODULES_HELPERS_H_

#include <omnetpp.h>
#include <map>
#include <sstream>
#include <string> // ADDED
using namespace omnetpp;
using namespace std;

/*
Message kinds:
... (all your message kinds remain the same) ...
*/

enum {
    DNS_QUERY=10, DNS_RESPONSE=11,
    HTTP_GET=20, HTTP_RESPONSE=21,
    DHCP_DISCOVER=30, DHCP_OFFER=31, DHCP_REQUEST=32, DHCP_ACK=33,
    RIP_UPDATE=40,

    TCP_SYN=50,
    TCP_SYN_ACK=51,
    TCP_ACK=52,
    TCP_DATA=53,
    TCP_FIN=54,
    TCP_FIN_ACK=55
};


static cMessage* mk(const char* name, int kind, long src, long dst) {
    auto *m = new cMessage(name, kind);
    m->addPar("src").setLongValue(src);
    m->addPar("dst").setLongValue(dst);
    return m;
}
static inline long SRC(cMessage* m){ return m->par("src").longValue(); }
static inline long DST(cMessage* m){ return m->par("dst").longValue(); }

// --- ADDED THIS FUNCTION ---
// This function applies a simple XOR cipher.
// It's symmetrical: calling it once encrypts, calling it again decrypts.
static inline std::string xorEncryptDecrypt(std::string data, char key) {
    std::string result = data;
    for (int i = 0; i < data.length(); i++) {
        result[i] = data[i] ^ key; // Apply bitwise XOR with the key
    }
    return result;
}
// --- END OF ADDED FUNCTION ---


#endif /* MODULES_HELPERS_H_ */
