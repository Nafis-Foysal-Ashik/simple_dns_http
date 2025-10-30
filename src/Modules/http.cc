#include <omnetpp.h>
#include "helpers.h"
#include <map>
#include <sstream>

using namespace omnetpp;
using namespace std;

// (Struct TcpConnection remains the same)
struct TcpConnection {
    enum { LISTEN, SYN_RCVD, ESTABLISHED, FIN_SENT, CLOSED };
    int state = LISTEN;
    long clientId = -1;
};

class HTTP : public cSimpleModule {
  private:
    int addr = 0;
    int pageSizeBytes;
    map<long, TcpConnection> connections;

    // --- ADDED ---
    std::string pageContent = "This is the secret webpage content!";
    char encryptionKey = 'K'; // Our simple key
    // --- END ADDED ---

  protected:
    void initialize() override {
        addr = par("address");
        pageSizeBytes = par("pageSizeBytes").intValue();
        // We'll use our own page content, but we can log the old param
        EV_INFO << "[HTTP Server 192.168.1." << addr << "] Initialized. (Param PageSize=" << pageSizeBytes << "B)\n";
    }

    void handleMessage(cMessage *msg) override;
    void finish() override;
};
Define_Module(HTTP);


void HTTP::handleMessage(cMessage *msg) {
    if (msg->isSelfMessage()) {
        EV_WARN << "[HTTP Server 192.168.1." << addr << "] Received unexpected self-message.\n";
        delete msg;
        return;
    }

    long clientId = SRC(msg);
    EV_DETAIL << "[HTTP Server 192.168.1." << addr << "] Received message '" << msg->getName() << "' kind=" << msg->getKind() << " from Client=192.168.1." << clientId << "\n";

    if (!connections.count(clientId)) {
        EV_INFO << "[HTTP Server 192.168.1." << addr << "] New connection initiated by Client=192.168.1." << clientId << "\n";
        connections[clientId] = TcpConnection();
        connections[clientId].clientId = clientId;
    }
    TcpConnection& conn = connections[clientId];

    switch (msg->getKind()) {
        case TCP_SYN: {
            // (This case is unchanged)
            if (conn.state == TcpConnection::LISTEN) {
                EV_INFO << "[HTTP Server 192.168.1." << addr << "] <<< Received TCP_SYN from Client=192.168.1." << clientId << "\n";
                conn.state = TcpConnection::SYN_RCVD;
                EV_INFO << "[HTTP Server 192.168.1." << addr << "] --- TCP State (Client=192.168.1." << clientId << "): SYN_RCVD\n";
                EV_INFO << "[HTTP Server 192.168.1." << addr << "] >>> Sending TCP_SYN_ACK to Client=192.168.1." << clientId << "\n";
                auto *synAck = mk("TCP_SYN_ACK", TCP_SYN_ACK, addr, clientId);
                send(synAck, "ppp$o");
            } else {
                EV_WARN << "[HTTP Server 192.168.1." << addr << "] Ignoring SYN in state " << conn.state << "\n";
            }
            break;
        }

        case TCP_ACK: {
            // (This case is unchanged)
            EV_INFO << "[HTTP Server 192.168.1." << addr << "] <<< Received TCP_ACK from Client=192.168.1." << clientId << "\n";
            if (conn.state == TcpConnection::SYN_RCVD) {
                EV_INFO << "[HTTP Server 192.168.1." << addr << "] TCP Handshake COMPLETE with Client=192.168.1." << clientId << "\n";
                conn.state = TcpConnection::ESTABLISHED;
                EV_INFO << "[HTTP Server 192.168.1." << addr << "] --- TCP State (Client=192.168.1." << clientId << "): ESTABLISHED\n";
            }
            else if (conn.state == TcpConnection::ESTABLISHED) {
                 EV_DETAIL << "[HTTP Server 192.168.1." << addr << "] Received ACK for GET request from Client=192.168.1." << clientId << ". Ignoring.\n";
            }
            break;
        }

        // --- MODIFIED THIS CASE ---
        case TCP_DATA: {
            if (conn.state == TcpConnection::ESTABLISHED && msg->hasPar("isGetRequest") && msg->par("isGetRequest").boolValue()) {
                EV_INFO << "[HTTP Server 192.168.1." << addr << "] <<< Received GET request from Client=192.168.1." << clientId << "\n";

                // 1. Encrypt the content
                std::string encryptedContent = xorEncryptDecrypt(pageContent, encryptionKey);
                EV_INFO << "[HTTP Server 192.168.1." << addr << "] >>> Sending ENCRYPTED data: '" << encryptedContent << "'\n";

                // 2. Create the packet
                auto *data = mk("TCP_DATA", TCP_DATA, addr, clientId);
                data->addPar("payloadBytes").setLongValue(pageContent.length());
                data->addPar("payloadData").setStringValue(encryptedContent.c_str()); // Add encrypted string
                send(data, "ppp$o");

                // 3. Send FIN
                EV_INFO << "[HTTP Server 192.168.1." << addr << "] >>> Sending TCP_FIN to Client=192.168.1." << clientId << "\n";
                auto *fin = mk("TCP_FIN", TCP_FIN, addr, clientId);
                send(fin, "ppp$o");
                conn.state = TcpConnection::FIN_SENT;
                EV_INFO << "[HTTP Server 192.168.1." << addr << "] --- TCP State (Client=192.168.1." << clientId << "): FIN_SENT\n";
            } else {
                 EV_WARN << "[HTTP Server 192.168.1." << addr << "] Ignoring unexpected TCP_DATA in state " << conn.state << "\n";
            }
            break;
        }
        // --- END MODIFICATION ---

        case TCP_FIN_ACK: {
            // (This case is unchanged)
            EV_INFO << "[HTTP Server 192.168.1." << addr << "] <<< Received TCP_FIN_ACK from Client=192.168.1." << clientId << "\n";
            if (conn.state == TcpConnection::FIN_SENT) {
                EV_INFO << "[HTTP Server 192.168.1." << addr << "] Connection fully closed with Client=192.168.1." << clientId << "\n";
                conn.state = TcpConnection::CLOSED;
                EV_INFO << "[HTTP Server 192.168.1." << addr << "] --- TCP State (Client=192.168.1." << clientId << "): CLOSED\n";
                connections.erase(clientId);
            } else {
                 EV_WARN << "[HTTP Server 192.168.1." << addr << "] Ignoring FIN_ACK in state " << conn.state << "\n";
            }
            break;
        }

        default:
            EV_WARN << "[HTTP Server 192.168.1." << addr << "] Received unexpected message kind=" << msg->getKind() << "\n";
    }
    delete msg;
}

void HTTP::finish() {
    EV_INFO << "[HTTP Server 192.168.1." << addr << "] Simulation finishing. Clearing connections.\n";
    connections.clear();
}
