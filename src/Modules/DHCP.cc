#include <omnetpp.h>
#include "helpers.h" // Include helpers for message kinds
#include <map>
#include <sstream> // Needed for stringstream
#include <string>  // Needed for string

using namespace omnetpp;

class DHCP : public cSimpleModule {
  private:
    int addr;     // This server's static IP
    int nextIP;   // The next IP to offer from the pool
    int endIP;    // The last IP in the pool

    // Maps to track the DHCP process
    std::map<long, int> offeredIPs; // client ID -> offered IP
    std::map<long, int> leasedIPs;  // client ID -> leased IP
    std::map<int, long> ipToClient; // ip -> client ID (for uniqueness)
    std::map<int, bool> reserved;   // ip -> isReserved

  protected:
    void initialize() override {
        addr = par("address");
        nextIP = par("startIP");
        endIP = par("endIP"); // Get end of range
        EV_INFO << "[DHCP Server 192.168.1." << addr << "] Initialized. Pool: 192.168.1." << nextIP << " to 192.168.1." << endIP << ".\n";

        // Read and parse reserved IPs
        const char* s = par("reservedIPs").stringValue();
        std::stringstream ss(s ? s : "");
        std::string item;
        while (getline(ss, item, ',')) {
            if (item.empty()) continue;
            try {
                 int reservedIP = std::stoi(item);
                 if (reservedIP > 0) {
                     reserved[reservedIP] = true;
                     EV_INFO << "[DHCP Server 192.168.1." << addr << "] Reserving static IP: 192.168.1." << reservedIP << "\n";
                 }
            } catch (const std::exception& e) {
                 EV_ERROR << "[DHCP Server 192.168.1." << addr << "] Error parsing reservedIPs '" << item << "': " << e.what() << "\n";
            }
        }
    }

    void handleMessage(cMessage *msg) override {
        EV_DETAIL << "[DHCP Server 192.168.1." << addr << "] Received message '" << msg->getName() << "' kind=" << msg->getKind() << "\n";
        switch (msg->getKind()) {
            case DHCP_DISCOVER: {
                long clientId = SRC(msg);
                EV_INFO << "[DHCP Server 192.168.1." << addr << "] <<< Received DHCP_DISCOVER from ClientID=" << clientId << "\n";

                int offeredIP = -1; // -1 means no IP found yet

                if (leasedIPs.count(clientId)) {
                    offeredIP = leasedIPs[clientId];
                    EV_INFO << "[DHCP Server 192.168.1." << addr << "] Re-offering existing lease for IP=192.168.1." << offeredIP << ".\n";
                } else if (offeredIPs.count(clientId)) {
                    offeredIP = offeredIPs[clientId];
                    EV_INFO << "[DHCP Server 192.168.1." << addr << "] Re-offering previous offer for IP=192.168.1." << offeredIP << ".\n";
                } else {
                    // Find next available, non-leased, non-reserved IP
                    int potentialIP = nextIP;

                    while (potentialIP <= endIP && (ipToClient.count(potentialIP) || reserved.count(potentialIP))) {
                        if (ipToClient.count(potentialIP)) {
                             EV_DETAIL << "[DHCP Server 192.168.1." << addr << "] IP=192.168.1." << potentialIP << " is already leased. Trying next.\n";
                        } else {
                             EV_DETAIL << "[DHCP Server 192.168.1." << addr << "] IP=192.168.1." << potentialIP << " is reserved. Trying next.\n";
                        }
                        potentialIP++;
                    }

                    if (potentialIP > endIP) {
                        EV_WARN << "[DHCP Server 192.168.1." << addr << "] DHCP Pool exhausted. No IP to offer to ClientID=" << clientId << "\n";
                    } else {
                        offeredIP = potentialIP;
                        nextIP = potentialIP + 1;
                        offeredIPs[clientId] = offeredIP;
                        EV_INFO << "[DHCP Server 192.168.1." << addr << "] Offering NEW IP=192.168.1." << offeredIP << " to ClientID=" << clientId << "\n";
                    }
                }

                if (offeredIP != -1) {
                    EV_INFO << "[DHCP Server 192.168.1." << addr << "] >>> Sending DHCP_OFFER with IP=192.168.1." << offeredIP << " to ClientID=" << clientId << "\n";
                    auto *reply = mk("DHCP_OFFER", DHCP_OFFER, addr, clientId);
                    reply->addPar("ip").setLongValue(offeredIP);
                    send(reply, "ppp$o");
                }
                break;
            }

            case DHCP_REQUEST: {
                long clientId = SRC(msg);
                int requestedIP = (int)msg->par("ip").longValue();

                EV_INFO << "[DHCP Server 192.168.1." << addr << "] <<< Received DHCP_REQUEST from ClientID=" << clientId << " for IP=192.168.1." << requestedIP << "\n";

                if (offeredIPs.count(clientId) && offeredIPs[clientId] == requestedIP && !reserved.count(requestedIP)) {

                    if (ipToClient.count(requestedIP)) {
                         EV_WARN << "[DHCP Server 192.168.1." << addr << "] ClientID=" << clientId << " requested IP=192.168.1." << requestedIP
                                 << " which was just leased to " << ipToClient[requestedIP] << ". Ignoring request.\n";
                         offeredIPs.erase(clientId);
                    } else {
                        leasedIPs[clientId] = requestedIP;
                        ipToClient[requestedIP] = clientId;
                        offeredIPs.erase(clientId);

                        EV_INFO << "[DHCP Server 192.168.1." << addr << "] LEASING IP=192.168.1." << requestedIP << " to ClientID=" << clientId << "\n";

                        EV_INFO << "[DHCP Server 192.168.1." << addr << "] >>> Sending DHCP_ACK for IP=192.168.1." << requestedIP << " to ClientID=" << clientId << "\n";
                        auto *ack = mk("DHCP_ACK", DHCP_ACK, addr, clientId);
                        ack->addPar("ip").setLongValue(requestedIP);
                        send(ack, "ppp$o");
                    }
                } else {
                    EV_WARN << "[DHCP Server 192.168.1." << addr << "] ClientID=" << clientId << " requested IP=192.168.1." << requestedIP
                            << " which was NOT offered, already leased, or is reserved. Ignoring request.\n";
                }
                break;
            }

            default:
                EV_WARN << "[DHCP Server 192.168.1." << addr << "] Received unexpected message kind=" << msg->getKind() << "\n";
        }
        delete msg;
    }
};

Define_Module(DHCP);
