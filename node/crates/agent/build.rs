//! Generates the agent's API from its protocol buffers, which
//! internal/nodeapi is generated from as well. It needs protoc.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tonic_prost_build::configure().compile_protos(&["proto/crucible/node/v1/agent.proto"], &["proto"])?;
    Ok(())
}
