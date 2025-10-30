#include <omnetpp.h>
#include "helpers.h" // Needed for SRC and DST
#include <map>

using namespace omnetpp;

class Switch : public cSimpleModule
{
  private:
    // Forwarding table: maps destination address/ID to the output gate index
    std::map<long, int> forwardingTable;

  protected:
    virtual void handleMessage(cMessage *msg) override {
        // --- 1. Learning Phase ---
        long sourceId = SRC(msg); // Get the source address/ID
        cGate *arrivalGate = msg->getArrivalGate();
        int arrivalGateIndex = arrivalGate->getIndex(); // Get the index of the arrival gate (e.g., 0, 1, 2...)

        // Store or update the source's location in the table
        // We learn that sourceId is reachable via the arrivalGateIndex
        if (forwardingTable.count(sourceId) == 0 || forwardingTable[sourceId] != arrivalGateIndex) {
             EV_INFO << "Switch: Learned that host " << sourceId << " is at port " << arrivalGateIndex << "\n";
             forwardingTable[sourceId] = arrivalGateIndex;
        }


        // --- 2. Forwarding Phase ---
        long destId = DST(msg); // Get the destination address/ID

        // Check if we know the destination port
        if (forwardingTable.count(destId)) {
            int destGateIndex = forwardingTable[destId];

            // Only forward if the destination port is different from the arrival port
            if (destGateIndex != arrivalGateIndex) {
                EV_INFO << "Switch: Forwarding '" << msg->getName() << "' to known port " << destGateIndex << " for dest " << destId << "\n";
                send(msg, "ethg$o", destGateIndex); // Send only to the known port
            } else {
                // Destination is on the same port it arrived from (no need to send back)
                EV_INFO << "Switch: Destination " << destId << " is on the same port (" << arrivalGateIndex << ") packet arrived on. Dropping.\n";
                delete msg; // Drop the packet
            }
        } else {
            // Destination unknown, or it's a broadcast (like DHCP Discover originally)
            // Flood to all ports *except* the arrival port
            EV_INFO << "Switch: Destination " << destId << " unknown. Flooding '" << msg->getName() << "' to all ports except " << arrivalGateIndex << "\n";
            int n = gateSize("ethg");
            for (int i = 0; i < n; i++) {
                if (i != arrivalGateIndex) { // Don't send back out the arrival gate
                    send(msg->dup(), "ethg$o", i);
                }
            }
            delete msg; // Delete the original message
        }
    }
};

Define_Module(Switch);
