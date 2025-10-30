#include <omnetpp.h>
#include "helpers.h"
#include <map>
#include <sstream>
using namespace omnetpp;
using namespace std;

class PC : public cSimpleModule {
  private:
    int myIP = -1;
    int dnsAddr = 2;
    int dhcpServerAddr = 0;
    string qname;
    cMessage *startEvt = nullptr;

    // Simplified TCP state
    enum { TCP_IDLE, TCP_SYN_SENT, TCP_ESTABLISHED, TCP_FIN_WAIT };
    int tcpState = TCP_IDLE;
    long httpAddr = -1;

    // --- ADDED ---
    char encryptionKey = 'K'; // Must be the same key as the server!
    // --- END ADDED ---

  protected:
    void initialize() override {
        // (This function is unchanged)
        dnsAddr = par("dnsAddr");
        dhcpServerAddr = par("dhcpServerAddr");
        qname = par("dnsQuery").stdstringValue();
        startEvt = new cMessage("start");
        scheduleAt(simTime() + SimTime(par("startAt").doubleValue()), startEvt);
        EV_INFO << "[PC id=" << getId() << "] Initialized. Target DNS=192.168.1." << dnsAddr << ", DHCP=192.168.1." << dhcpServerAddr << ", Query='" << qname << "'\n";
    }

    void handleMessage(cMessage *msg) override {
        // (Start-up logic is unchanged)
        if (msg->isSelfMessage()) {
            myIP = -1;
            tcpState = TCP_IDLE;
            EV_INFO << "[PC id=" << getId() << "] Starting operation...\n";
            EV_INFO << "[PC id=" << getId() << "] >>> Sending DHCP_DISCOVER (Src=ID=" << getId() << ", Dst=192.168.1." << dhcpServerAddr << ")\n";
            auto *q = mk("DHCP_DISCOVER", DHCP_DISCOVER, getId(), dhcpServerAddr);
            send(q, "ppp$o");
            delete msg;
            startEvt = nullptr;
            return;
        }

        EV_DETAIL << "[PC id=" << getId() << "] Received message '" << msg->getName() << "' kind=" << msg->getKind() << "\n";
        switch (msg->getKind()) {
            // (DHCP cases are unchanged)
            case DHCP_OFFER: {
                if (DST(msg) != getId()) { break; }
                long offeredIP = msg->par("ip").longValue();
                long serverAddr = SRC(msg);
                EV_INFO << "[PC id=" << getId() << "] <<< Received DHCP_OFFER for IP=192.168.1." << offeredIP << " from Server=192.168.1." << serverAddr << "\n";
                EV_INFO << "[PC id=" << getId() << "] >>> Sending DHCP_REQUEST for IP=192.168.1." << offeredIP << " (Src=ID=" << getId() << ", Dst=192.168.1." << serverAddr << ")\n";
                auto *req = mk("DHCP_REQUEST", DHCP_REQUEST, getId(), serverAddr);
                req->addPar("ip").setLongValue(offeredIP);
                send(req, "ppp$o");
                break;
            }
            case DHCP_ACK: {
                if (DST(msg) != getId()) { break; }
                myIP = (int)msg->par("ip").longValue();
                EV_INFO << "[PC id=" << getId() << "] <<< Received DHCP_ACK. Assigned IP=192.168.1." << myIP << "\n";

                EV_INFO << "[PC id=" << getId() << "] >>> Sending DNS_QUERY for '" << qname.c_str() << "' (Src=192.168.1." << myIP << ", Dst=192.168.1." << dnsAddr << ")\n";
                auto *q = mk("DNS_QUERY", DNS_QUERY, myIP, dnsAddr);
                q->addPar("qname").setStringValue(qname.c_str());
                send(q, "ppp$o");
                break;
            }
            // (DNS_RESPONSE is unchanged)
            case DNS_RESPONSE: {
                if (myIP == -1 || DST(msg) != myIP) { break; }
                httpAddr = msg->par("answer").longValue();
                string receivedQname = msg->par("qname").stringValue();
                EV_INFO << "[PC id=" << getId() << "] <<< Received DNS_RESPONSE for '" << receivedQname << "' -> Answer=192.168.1." << httpAddr << " from DNS=192.168.1." << SRC(msg) << "\n";

                if (httpAddr == getParentModule()->par("evilIP").intValue()) {
                     EV_WARN << "[PC id=" << getId() << "] !!! DNS Response appears to be SPOOFED (Answer=192.168.1." << httpAddr << ") !!! Proceeding anyway...\n";
                }

                EV_INFO << "[PC id=" << getId() << "] >>> Initiating TCP Handshake with HTTP Server=192.168.1." << httpAddr << " (Src=192.168.1." << myIP << ")\n";
                EV_INFO << "[PC id=" << getId() << "] >>> Sending TCP_SYN\n";
                auto *syn = mk("TCP_SYN", TCP_SYN, myIP, httpAddr);
                send(syn, "ppp$o");
                tcpState = TCP_SYN_SENT;
                EV_INFO << "[PC id=" << getId() << "] --- TCP State: SYN_SENT\n";
                break;
            }
            // (TCP_SYN_ACK is unchanged)
            case TCP_SYN_ACK: {
                if (tcpState != TCP_SYN_SENT || DST(msg) != myIP) { break; }
                EV_INFO << "[PC id=" << getId() << "] <<< Received TCP_SYN_ACK from Server=192.168.1." << SRC(msg) << "\n";
                tcpState = TCP_ESTABLISHED;
                EV_INFO << "[PC id=" << getId() << "] --- TCP State: ESTABLISHED\n";

                EV_INFO << "[PC id=" << getId() << "] >>> Sending TCP_ACK (handshake complete)\n";
                auto *ack = mk("TCP_ACK", TCP_ACK, myIP, httpAddr);
                send(ack, "ppp$o");

                EV_INFO << "[PC id=" << getId() << "] >>> Sending HTTP GET request (as TCP_DATA)\n";
                auto *getReq = mk("TCP_DATA_GET", TCP_DATA, myIP, httpAddr);
                getReq->addPar("isGetRequest").setBoolValue(true);
                getReq->addPar("payloadBytes").setLongValue(100);
                send(getReq, "ppp$o");
                break;
            }

            // --- MODIFIED THIS CASE ---
            case TCP_DATA: {
                if (tcpState != TCP_ESTABLISHED || DST(msg) != myIP) { break; }
                long payload = msg->par("payloadBytes").longValue();
                EV_INFO << "[PC id=" << getId() << "] <<< Received TCP_DATA (len=" << payload << ") from Server=192.168.1." << SRC(msg) << "\n";

                // 1. Check if the payloadData exists
                if (msg->hasPar("payloadData")) {
                    const char* encryptedContent = msg->par("payloadData").stringValue();
                    EV_INFO << "[PC id=" << getId() << "] Received ENCRYPTED data: '" << encryptedContent << "'\n";

                    // 2. Decrypt it
                    std::string decryptedContent = xorEncryptDecrypt(encryptedContent, encryptionKey);
                    EV_INFO << "[PC id=" << getId() << "] Data DECRYPTED: '" << decryptedContent << "'\n";
                } else {
                    EV_INFO << "[PC id=" << getId() << "] File download complete (no payloadData found).\n";
                }

                // 3. Send ACK
                EV_INFO << "[PC id=" << getId() << "] >>> Sending TCP_ACK (for data)\n";
                auto *ack = mk("TCP_ACK", TCP_ACK, myIP, httpAddr);
                send(ack, "ppp$o");
                break;
            }
            // --- END MODIFICATION ---

            // (TCP_FIN is unchanged)
            case TCP_FIN: {
                if (DST(msg) != myIP) { break; }
                EV_INFO << "[PC id=" << getId() << "] <<< Received TCP_FIN from Server=192.168.1." << SRC(msg) << "\n";
                EV_INFO << "[PC id=" << getId() << "] >>> Sending TCP_FIN_ACK\n";
                auto *finAck = mk("TCP_FIN_ACK", TCP_FIN_ACK, myIP, httpAddr);
                send(finAck, "ppp$o");

                EV_INFO << "[PC id=" << getId() << "] Connection closed.\n";
                tcpState = TCP_IDLE;
                EV_INFO << "[PC id=" << getId() << "] --- TCP State: IDLE (Closed)\n";
                break;
            }

            default:
                EV_WARN << "[PC id=" << getId() << "] Received unexpected message kind=" << msg->getKind() << "\n";
        }
        delete msg;
    }

    void finish() override {
        EV_INFO << "[PC id=" << getId() << "] Simulation finishing.\n";
        if (startEvt) {
            cancelAndDelete(startEvt);
        }
    }
};
Define_Module(PC);
