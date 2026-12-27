use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{Error, SeqAccess, Visitor},
    ser::{SerializeSeq, SerializeStruct},
};
use std::{borrow::Cow, num::NonZeroU32};
use zbus_names::{BusName, ErrorName, InterfaceName, MemberName, UniqueName};
use zvariant::{
    Endian, ObjectPath, Signature, Type, Value,
    serialized::{Data, Format},
};

use crate::{
    Result,
    message::{FieldCode, Header, Message},
};

/// A collection of [`Field`] instances.
///
/// [`Field`]: enum.Field.html
#[derive(Debug, Default, Clone, Type)]
#[zvariant(signature = "a(yv)")]
pub(crate) struct Fields<'f> {
    pub path: Option<ObjectPath<'f>>,
    pub interface: Option<InterfaceName<'f>>,
    pub member: Option<MemberName<'f>>,
    pub error_name: Option<ErrorName<'f>>,
    pub reply_serial: Option<NonZeroU32>,
    pub destination: Option<BusName<'f>>,
    pub sender: Option<UniqueName<'f>>,
    pub signature: Cow<'f, Signature>,
    pub unix_fds: Option<u32>,
}

impl<'f> Fields<'f> {
    /// Create an empty collection of fields.
    pub fn new() -> Self {
        Self::default()
    }

    /// Read the fields of a received message from `data`: the length of their array, then the
    /// fields.
    ///
    /// Fields whose codes zbus doesn't know are ignored, as the D-Bus specification asks. Their
    /// values are only skipped: decoding one could fail where the message is fine, as for a file
    /// descriptor that didn't come with it.
    pub fn read<'d: 'f>(data: &'d Data<'_, '_>, known: &'d KnownFields<'_, '_>) -> Result<Self> {
        let Some(known) = &known.0 else {
            return Ok(data.deserialize()?.0);
        };
        let mut fields = Self::new();
        for field in known.iter().flatten() {
            let ((code, value), _) = field.deserialize::<(FieldCode, Value<'_>)>()?;
            fields.set(code, value)?;
        }

        Ok(fields)
    }

    fn set(&mut self, code: FieldCode, value: Value<'f>) -> zvariant::Result<()> {
        match code {
            FieldCode::Path => self.path = Some(ObjectPath::try_from(value)?),
            FieldCode::Interface => self.interface = Some(name(value)?),
            FieldCode::Member => self.member = Some(name(value)?),
            FieldCode::ErrorName => self.error_name = Some(name(value)?),
            FieldCode::ReplySerial => {
                let serial = u32::try_from(value)?;
                self.reply_serial = Some(serial.try_into().map_err(zvariant::Error::custom)?)
            }
            FieldCode::Destination => self.destination = Some(name(value)?),
            FieldCode::Sender => self.sender = Some(name(value)?),
            FieldCode::Signature => self.signature = Cow::Owned(Signature::try_from(value)?),
            FieldCode::UnixFDs => self.unix_fds = Some(u32::try_from(value)?),
            FieldCode::Invalid => return Err(invalid("code")),
            FieldCode::Unknown => (),
        }

        Ok(())
    }
}

fn name<'f, T>(value: Value<'f>) -> zvariant::Result<T>
where
    T: TryFrom<Value<'f>>,
    T::Error: std::fmt::Display,
{
    T::try_from(value).map_err(zvariant::Error::custom)
}

fn invalid(what: &str) -> zvariant::Error {
    zvariant::Error::custom(format_args!("invalid {what} in a message header field"))
}

/// Where the fields that zbus knows lie, in a header that has others too. `None` if it has no
/// others, as nearly every message: its fields are then read as they are.
///
/// There is one place for each known code, so that a header that repeats fields takes no more
/// memory than others. The last of them counts, as where all fields are read.
pub(crate) struct KnownFields<'bytes, 'fds>(Option<[Option<Data<'bytes, 'fds>>; 9]>);

impl<'bytes, 'fds> KnownFields<'bytes, 'fds> {
    /// Go through the fields in `data`: the length of their array, then the fields.
    pub fn find(data: &Data<'bytes, 'fds>) -> Result<Self> {
        let mut skipper = Skipper {
            bytes: data.bytes(),
            pos: 0,
            offset: data.context().position(),
            endian: data.context().endian(),
        };
        let len = skipper.len_u32()?;
        let end = skipper.pos.checked_add(len);
        skipper.bytes = end
            .and_then(|end| data.bytes().get(..end))
            .ok_or_else(|| invalid("length"))?;

        let mut known = [const { None }; 9];
        let mut unknown = false;
        while skipper.pos < skipper.bytes.len() {
            skipper.padding(8)?;
            let start = skipper.pos;
            let code = skipper.byte()?;
            // The variant is in the array of the fields, and in the structure of its field.
            skipper.variant(2)?;
            match code {
                0 => return Err(invalid("code").into()),
                1..=9 => known[usize::from(code) - 1] = Some(start..skipper.pos),
                _ => unknown = true,
            }
        }

        Ok(Self(unknown.then(|| {
            known.map(|range| range.map(|range| data.slice(range)))
        })))
    }
}

/// How many containers a value can be in, at most.
const MAX_DEPTH: u8 = 64;

/// Skips values in the D-Bus format, reading no more of them than their padding and what tells
/// where they end.
struct Skipper<'b> {
    bytes: &'b [u8],
    pos: usize,
    /// Where `bytes` start in the message, which is what padding is counted from.
    offset: usize,
    endian: Endian,
}

impl<'b> Skipper<'b> {
    fn take(&mut self, len: usize) -> zvariant::Result<&'b [u8]> {
        let end = self.pos.checked_add(len);
        let taken = end.and_then(|end| self.bytes.get(self.pos..end));
        let taken = taken.ok_or_else(|| invalid("length"))?;
        self.pos += len;

        Ok(taken)
    }

    fn byte(&mut self) -> zvariant::Result<u8> {
        self.take(1).map(|bytes| bytes[0])
    }

    fn len_u32(&mut self) -> zvariant::Result<usize> {
        self.take(4)
            .map(|bytes| self.endian.read_u32(bytes) as usize)
    }

    fn padding(&mut self, alignment: usize) -> zvariant::Result<()> {
        let len = (self.offset + self.pos).wrapping_neg() % alignment;
        match self.take(len)?.iter().all(|byte| *byte == 0) {
            true => Ok(()),
            false => Err(invalid("padding")),
        }
    }

    /// Skip a variant in `depth` containers: the signature of its value, then the value.
    fn variant(&mut self, depth: u8) -> zvariant::Result<()> {
        let len = self.byte()?;
        let bytes = self.take(len.into())?;
        let signature = Signature::from_bytes(bytes).map_err(|_| invalid("signature"))?;
        // A variant holds one complete type. Several are parsed as a structure, and none as a unit.
        let single = match signature {
            Signature::Unit => false,
            Signature::Structure(_) => signature.string_len() == bytes.len(),
            _ => true,
        };
        // Where zvariant is built for GVariant as well, `m` is the maybe type, which D-Bus lacks.
        if !single || bytes.contains(&b'm') {
            return Err(invalid("signature"));
        }
        // The 0 that ends it. zvariant doesn't check it either, and being stricter than it is here
        // would end the connection on messages that zbus took before.
        self.byte()?;

        self.value(&signature, depth + 1)
    }

    /// Skip a value of the type of `signature`, in `depth` containers.
    fn value(&mut self, signature: &Signature, depth: u8) -> zvariant::Result<()> {
        // This also keeps the recursion bounded.
        if depth > MAX_DEPTH {
            return Err(invalid("nesting"));
        }
        let alignment = signature.alignment(Format::DBus);
        self.padding(alignment)?;

        match signature {
            // The length of a string, or of a signature, doesn't count the 0 that ends it.
            Signature::Str | Signature::ObjectPath => {
                let len = self.len_u32()?;
                self.take(len)?;
                self.byte()?;
            }
            Signature::Signature => {
                let len = self.byte()?;
                self.take(len.into())?;
                self.byte()?;
            }
            Signature::Variant => self.variant(depth)?,
            // The length of an array doesn't count the padding before its first element.
            Signature::Array(element) => {
                let len = self.len_u32()?;
                self.padding(element.alignment(Format::DBus))?;
                self.take(len)?;
            }
            Signature::Dict { .. } => {
                let len = self.len_u32()?;
                self.padding(8)?;
                self.take(len)?;
            }
            Signature::Structure(fields) => {
                for field in fields.iter() {
                    self.value(field, depth + 1)?;
                }
            }
            // The values of any other type are of a fixed size, which is their alignment.
            _ => {
                self.take(alignment)?;
            }
        }

        Ok(())
    }
}

impl Serialize for Fields<'_> {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut seq = serializer.serialize_seq(None)?;
        if let Some(path) = &self.path {
            seq.serialize_element(&(FieldCode::Path, Value::from(path)))?;
        }
        if let Some(interface) = &self.interface {
            seq.serialize_element(&(FieldCode::Interface, Value::from(interface.as_str())))?;
        }
        if let Some(member) = &self.member {
            seq.serialize_element(&(FieldCode::Member, Value::from(member.as_str())))?;
        }
        if let Some(error_name) = &self.error_name {
            seq.serialize_element(&(FieldCode::ErrorName, Value::from(error_name.as_str())))?;
        }
        if let Some(reply_serial) = self.reply_serial {
            seq.serialize_element(&(FieldCode::ReplySerial, Value::from(reply_serial.get())))?;
        }
        if let Some(destination) = &self.destination {
            seq.serialize_element(&(FieldCode::Destination, Value::from(destination.as_str())))?;
        }
        if let Some(sender) = &self.sender {
            seq.serialize_element(&(FieldCode::Sender, Value::from(sender.as_str())))?;
        }
        if !matches!(&*self.signature, Signature::Unit) {
            seq.serialize_element(&(FieldCode::Signature, SignatureSerializer(&self.signature)))?;
        }
        if let Some(unix_fds) = self.unix_fds {
            seq.serialize_element(&(FieldCode::UnixFDs, Value::from(unix_fds)))?;
        }
        seq.end()
    }
}

/// Our special serializer for [`Value::Signature`].
///
/// Normally `Value` would use the default serializer for `Signature`, which will include the `()`
/// for strucutures but for body signature, that's what what the D-Bus expects so we do the same as
/// `Value` here, except we serialize signature value as string w/o the `()`.
#[derive(Debug, Type)]
#[zvariant(signature = "v")]
struct SignatureSerializer<'a>(&'a Signature);

impl Serialize for SignatureSerializer<'_> {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut structure = serializer.serialize_struct("Variant", 2)?;

        structure.serialize_field("signature", &Signature::Signature)?;

        let signature_str = self.0.to_string_no_parens();
        structure.serialize_field("value", &signature_str)?;

        structure.end()
    }
}

impl<'de: 'f, 'f> Deserialize<'de> for Fields<'f> {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_seq(FieldsVisitor)
    }
}

struct FieldsVisitor;

impl<'de> Visitor<'de> for FieldsVisitor {
    type Value = Fields<'de>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("D-Bus message header fields")
    }

    fn visit_seq<V>(self, mut visitor: V) -> std::result::Result<Fields<'de>, V::Error>
    where
        V: SeqAccess<'de>,
    {
        let mut fields = Fields::new();
        while let Some((code, value)) = visitor.next_element::<(FieldCode, Value<'de>)>()? {
            fields.set(code, value).map_err(V::Error::custom)?;
        }

        Ok(fields)
    }
}

/// A byte range of a field in a Message, used in [`QuickFields`].
///
/// Some invalid encodings (end = 0) are used to indicate "not cached" and "not present".
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct FieldPos {
    start: u32,
    end: u32,
}

impl FieldPos {
    pub fn new_not_present() -> Self {
        Self { start: 1, end: 0 }
    }

    pub fn build(msg_buf: &[u8], field_buf: &str) -> Option<Self> {
        let buf_start = msg_buf.as_ptr() as usize;
        let field_start = field_buf.as_ptr() as usize;
        let offset = field_start.checked_sub(buf_start)?;
        if offset <= msg_buf.len() && offset + field_buf.len() <= msg_buf.len() {
            Some(Self {
                start: offset.try_into().ok()?,
                end: (offset + field_buf.len()).try_into().ok()?,
            })
        } else {
            None
        }
    }

    pub fn new<T>(msg_buf: &[u8], field: Option<&T>) -> Self
    where
        T: std::ops::Deref<Target = str>,
    {
        field
            .and_then(|f| Self::build(msg_buf, f.deref()))
            .unwrap_or_else(Self::new_not_present)
    }

    /// Reassemble a previously cached field.
    ///
    /// **NOTE**: The caller must ensure that the `msg_buff` is the same one `build` was called for.
    /// Otherwise, you'll get a panic.
    pub fn read<'m, T>(&self, msg_buf: &'m [u8]) -> Option<T>
    where
        T: TryFrom<&'m str>,
        T::Error: std::fmt::Debug,
    {
        match self {
            Self {
                start: 0..=1,
                end: 0,
            } => None,
            Self { start, end } => {
                let s = std::str::from_utf8(&msg_buf[(*start as usize)..(*end as usize)])
                    .expect("Invalid utf8 when reconstructing string");
                // We already check the fields during the construction of `Self`.
                T::try_from(s)
                    .map(Some)
                    .expect("Invalid field reconstruction")
            }
        }
    }
}

/// A cache of the Message header fields.
#[derive(Debug, Default, Clone)]
pub(crate) struct QuickFields {
    path: FieldPos,
    interface: FieldPos,
    member: FieldPos,
    error_name: FieldPos,
    reply_serial: Option<NonZeroU32>,
    destination: FieldPos,
    sender: FieldPos,
    signature: Signature,
    unix_fds: Option<u32>,
}

impl QuickFields {
    pub fn new(buf: &[u8], header: &Header<'_>) -> Self {
        Self {
            path: FieldPos::new(buf, header.path()),
            interface: FieldPos::new(buf, header.interface()),
            member: FieldPos::new(buf, header.member()),
            error_name: FieldPos::new(buf, header.error_name()),
            reply_serial: header.reply_serial(),
            destination: FieldPos::new(buf, header.destination()),
            sender: FieldPos::new(buf, header.sender()),
            signature: header.signature().clone(),
            unix_fds: header.unix_fds(),
        }
    }

    pub fn path<'m>(&self, msg: &'m Message) -> Option<ObjectPath<'m>> {
        self.path.read(msg.data())
    }

    pub fn interface<'m>(&self, msg: &'m Message) -> Option<InterfaceName<'m>> {
        self.interface.read(msg.data())
    }

    pub fn member<'m>(&self, msg: &'m Message) -> Option<MemberName<'m>> {
        self.member.read(msg.data())
    }

    pub fn error_name<'m>(&self, msg: &'m Message) -> Option<ErrorName<'m>> {
        self.error_name.read(msg.data())
    }

    pub fn reply_serial(&self) -> Option<NonZeroU32> {
        self.reply_serial
    }

    pub fn destination<'m>(&self, msg: &'m Message) -> Option<BusName<'m>> {
        self.destination.read(msg.data())
    }

    pub fn sender<'m>(&self, msg: &'m Message) -> Option<UniqueName<'m>> {
        self.sender.read(msg.data())
    }

    pub fn signature(&self) -> &Signature {
        &self.signature
    }

    pub fn unix_fds(&self) -> Option<u32> {
        self.unix_fds
    }
}
