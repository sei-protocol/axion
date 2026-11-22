//! The Autobahn field numbering of the network this process talks to. It is
//! chosen once, before the first message is encoded or decoded, and every
//! renumbered message reads it to encode, hash and decode itself.

use std::sync::OnceLock;

/// A numbering of the Autobahn messages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Wire {
    /// The numbering of the running Giga networks.
    #[default]
    Giga0,
    /// seid main's numbering, where lane votes carry their epoch.
    SeidMain,
}

static WIRE: OnceLock<Wire> = OnceLock::new();

/// Chooses the numbering of this process. It fails with the numbering in
/// use when another was chosen, or a message was encoded, first.
pub fn set(wire: Wire) -> Result<(), Wire> {
    match *WIRE.get_or_init(|| wire) {
        w if w == wire => Ok(()),
        w => Err(w),
    }
}

/// The numbering of this process; reading it fixes it.
#[inline]
pub fn get() -> Wire {
    *WIRE.get_or_init(Wire::default)
}

/// Declares a message whose field numbers depend on the [`Wire`], with the
/// fields of each numbering listed in ascending field-number order. A field
/// missing from a numbering is neither encoded nor decoded in it.
macro_rules! renumbered {
    (
        $(#[$meta:meta])*
        pub struct $name:ident { $(pub $field:ident: $ty:ty,)* }
        giga0 { $($f0:ident: $k0:ident = $t0:literal,)* }
        seid_main { $($f1:ident: $k1:ident = $t1:literal,)* }
    ) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Default, Debug)]
        pub struct $name { $(pub $field: $ty,)* }

        const _: () = {
            assert!($crate::wire::ascending(&[$($t0),*]));
            assert!($crate::wire::ascending(&[$($t1),*]));
        };

        impl ::prost::Message for $name {
            fn encode_raw(&self, buf: &mut impl ::prost::bytes::BufMut) {
                match $crate::wire::get() {
                    $crate::wire::Wire::Giga0 => {
                        $($crate::wire::field!(encode $k0, $t0, self.$f0, buf);)*
                    }
                    $crate::wire::Wire::SeidMain => {
                        $($crate::wire::field!(encode $k1, $t1, self.$f1, buf);)*
                    }
                }
            }

            fn merge_field(
                &mut self,
                tag: u32,
                wire_type: ::prost::encoding::WireType,
                buf: &mut impl ::prost::bytes::Buf,
                ctx: ::prost::encoding::DecodeContext,
            ) -> ::std::result::Result<(), ::prost::DecodeError> {
                match ($crate::wire::get(), tag) {
                    $(($crate::wire::Wire::Giga0, $t0) => {
                        $crate::wire::field!(merge $k0, self.$f0, wire_type, buf, ctx)
                    })*
                    $(($crate::wire::Wire::SeidMain, $t1) => {
                        $crate::wire::field!(merge $k1, self.$f1, wire_type, buf, ctx)
                    })*
                    _ => ::prost::encoding::skip_field(wire_type, tag, buf, ctx),
                }
            }

            fn encoded_len(&self) -> usize {
                match $crate::wire::get() {
                    $crate::wire::Wire::Giga0 => {
                        0 $(+ $crate::wire::field!(len $k0, $t0, self.$f0))*
                    }
                    $crate::wire::Wire::SeidMain => {
                        0 $(+ $crate::wire::field!(len $k1, $t1, self.$f1))*
                    }
                }
            }

            fn clear(&mut self) {
                *self = Self::default();
            }
        }
    };
}

/// Encodes, measures or merges one field of a [`renumbered`] message, by
/// kind: an optional `uint64`, `bytes` or `message`, a repeated `messages`,
/// or an `implicit` `uint64` that is not encoded when zero.
macro_rules! field {
    (encode uint64, $t:literal, $v:expr, $buf:ident) => {
        if let Some(v) = &$v {
            ::prost::encoding::uint64::encode($t, v, $buf)
        }
    };
    (encode bytes, $t:literal, $v:expr, $buf:ident) => {
        if let Some(v) = &$v {
            ::prost::encoding::bytes::encode($t, v, $buf)
        }
    };
    (encode message, $t:literal, $v:expr, $buf:ident) => {
        if let Some(v) = &$v {
            ::prost::encoding::message::encode($t, v, $buf)
        }
    };
    (encode messages, $t:literal, $v:expr, $buf:ident) => {
        ::prost::encoding::message::encode_repeated($t, &$v, $buf)
    };
    (encode implicit, $t:literal, $v:expr, $buf:ident) => {
        if $v != 0 {
            ::prost::encoding::uint64::encode($t, &$v, $buf)
        }
    };
    (len uint64, $t:literal, $v:expr) => {
        $v.as_ref()
            .map_or(0, |v| ::prost::encoding::uint64::encoded_len($t, v))
    };
    (len bytes, $t:literal, $v:expr) => {
        $v.as_ref()
            .map_or(0, |v| ::prost::encoding::bytes::encoded_len($t, v))
    };
    (len message, $t:literal, $v:expr) => {
        $v.as_ref()
            .map_or(0, |v| ::prost::encoding::message::encoded_len($t, v))
    };
    (len messages, $t:literal, $v:expr) => {
        ::prost::encoding::message::encoded_len_repeated($t, &$v)
    };
    (len implicit, $t:literal, $v:expr) => {
        if $v != 0 {
            ::prost::encoding::uint64::encoded_len($t, &$v)
        } else {
            0
        }
    };
    (merge uint64, $v:expr, $wt:ident, $buf:ident, $ctx:ident) => {
        ::prost::encoding::uint64::merge($wt, $v.get_or_insert(0), $buf, $ctx)
    };
    (merge bytes, $v:expr, $wt:ident, $buf:ident, $ctx:ident) => {
        ::prost::encoding::bytes::merge($wt, $v.get_or_insert_with(Vec::new), $buf, $ctx)
    };
    (merge message, $v:expr, $wt:ident, $buf:ident, $ctx:ident) => {
        ::prost::encoding::message::merge($wt, $v.get_or_insert_with(Default::default), $buf, $ctx)
    };
    (merge messages, $v:expr, $wt:ident, $buf:ident, $ctx:ident) => {
        ::prost::encoding::message::merge_repeated($wt, &mut $v, $buf, $ctx)
    };
    (merge implicit, $v:expr, $wt:ident, $buf:ident, $ctx:ident) => {
        ::prost::encoding::uint64::merge($wt, &mut $v, $buf, $ctx)
    };
}

pub(crate) use {field, renumbered};

#[doc(hidden)]
pub const fn ascending(tags: &[u32]) -> bool {
    let mut i = 1;
    while i < tags.len() {
        if tags[i - 1] >= tags[i] {
            return false;
        }
        i += 1;
    }
    true
}
