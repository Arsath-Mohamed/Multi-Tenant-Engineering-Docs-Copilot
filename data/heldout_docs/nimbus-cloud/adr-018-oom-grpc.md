# ADR-018: Control Plane gRPC Message Frame Caps

All internal telemetry agents enforce `grpc.max_receive_message_length` at `16MiB` and pause streaming once outbound queue depth hits the `8192` watermark to stop OOM kills.
