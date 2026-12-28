// A problem with the file itself. The message is shown to the person as it is.
export class CaptureError extends Error {}

// No real network packet is bigger than this (Wireshark uses the same limit).
export const MAX_PACKET_SIZE = 262144;
