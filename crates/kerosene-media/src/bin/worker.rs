//! Stand-alone worker binary, used by this crate's tests. The `kerosene`
//! binary runs the same code as `kerosene __media-worker`.
fn main() {
    kerosene_media::worker::main()
}
