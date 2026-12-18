# One formatter switch reaches both float writers

Open question · Agent review · Pinned excerpts · Interpretation and reported results unverified

The new opt-in lets non-finite values reach a custom formatter. A formatter overriding only f64 can still inherit the f32 writer, whose contract assumes finite input.

**Intent** Let a formatter choose how to represent non-finite floats while preserving the default null output.

**Attribution** serde-rs/json · inferred from the constructor and both serialization branches

**Check next** What happens when a formatter overrides just one width and receives NaN at the other?

**Limits** Source only. The exact output for a violated precondition is unknown. This concern applies to the opt-in path.

Only committed files are shown. Check that the branch still points to this revision.

```text
Report SHA-256 42c4e21925b6fcbb59d99d5e19ba8c3d8d8fa3889703ecf7685dad33db841ad5
base 20572a6d066958542d79cdd6cf1a7cd9f0c8e1f8 · tree 712a3b356e65989441c3395d5978f38661b83b85
merge 20572a6d066958542d79cdd6cf1a7cd9f0c8e1f8 · tree 712a3b356e65989441c3395d5978f38661b83b85
head 00a9e2a81cd8eb645bda89d14d4aff054e02003d · tree 8739e7c05465020c34f443233637058fb251d1ee
```

## Git excerpts with the agent’s interpretation

### dispatch · The opt-in bypasses the null fallback for both widths.

head 00a9e2a81cd8eb645bda89d14d4aff054e02003d · src/ser.rs&#58;160–190 · blob b3723bb0690a8903cb821ccef78e6e58b01effec

```text
    }

    #[inline]
    fn serialize_f32(self, value: f32) -> Result<()> {
        match value.classify() {
            FpCategory::Nan | FpCategory::Infinite if !self.send_nonfinite_numbers_to_formatter => self
                .formatter
                .write_null(&mut self.writer)
                .map_err(Error::io),
            _ => self
                .formatter
                .write_f32(&mut self.writer, value)
                .map_err(Error::io),
        }
    }

    #[inline]
    fn serialize_f64(self, value: f64) -> Result<()> {
        match value.classify() {
            FpCategory::Nan | FpCategory::Infinite if !self.send_nonfinite_numbers_to_formatter => self
                .formatter
                .write_null(&mut self.writer)
                .map_err(Error::io),
            _ => self
                .formatter
                .write_f64(&mut self.writer, value)
                .map_err(Error::io),
        }
    }

    #[inline]
```

### defaults · The inherited writers call format_finite and require a finite input.

head 00a9e2a81cd8eb645bda89d14d4aff054e02003d · src/ser.rs&#58;1686–1731 · blob b3723bb0690a8903cb821ccef78e6e58b01effec

```text
    ///
    /// This function **does not** check for NaN or infinity. If the input
    /// number is not a finite float, the printed representation will be some
    /// correctly formatted but unspecified numerical value.
    ///
    /// Please check [`is_finite`] yourself before calling this function, or
    /// check [`is_nan`] and [`is_infinite`] and handle those cases yourself
    /// with a different `Formatter` method.
    ///
    /// [`is_finite`]: f32::is_finite
    /// [`is_nan`]: f32::is_nan
    /// [`is_infinite`]: f32::is_infinite
    #[inline]
    fn write_f32<W>(&mut self, writer: &mut W, value: f32) -> io::Result<()>
    where
        W: ?Sized + io::Write,
    {
        let mut buffer = zmij::Buffer::new();
        let s = buffer.format_finite(value);
        writer.write_all(s.as_bytes())
    }

    /// Writes a floating point value like `-31.26e+12` to the specified writer.
    ///
    /// # Special cases
    ///
    /// This function **does not** check for NaN or infinity. If the input
    /// number is not a finite float, the printed representation will be some
    /// correctly formatted but unspecified numerical value.
    ///
    /// Please check [`is_finite`] yourself before calling this function, or
    /// check [`is_nan`] and [`is_infinite`] and handle those cases yourself
    /// with a different `Formatter` method.
    ///
    /// [`is_finite`]: f64::is_finite
    /// [`is_nan`]: f64::is_nan
    /// [`is_infinite`]: f64::is_infinite
    #[inline]
    fn write_f64<W>(&mut self, writer: &mut W, value: f64) -> io::Result<()>
    where
        W: ?Sized + io::Write,
    {
        let mut buffer = zmij::Buffer::new();
        let s = buffer.format_finite(value);
        writer.write_all(s.as_bytes())
    }
```

### option · The constructor controls the flag.

head 00a9e2a81cd8eb645bda89d14d4aff054e02003d · src/ser.rs&#58;48–61 · blob b3723bb0690a8903cb821ccef78e6e58b01effec

```text
    F: Formatter,
{
    /// Creates a new JSON visitor whose output will be written to the writer
    /// specified.
    #[inline]
    pub fn with_formatter(writer: W, formatter: F) -> Self {
        Serializer { writer, formatter, send_nonfinite_numbers_to_formatter: false }
    }

    /// Creates a new JSON visitor whose output will be written to the writer
    /// specified. Allows the formatted to format non finite floats
    #[inline]
    pub fn with_formatter_sending_nonfinite_floats_to_formatter(writer: W, formatter: F) -> Self {
        Serializer { writer, formatter, send_nonfinite_numbers_to_formatter: true }
```

## Suggested request · pending reviewer decision

Define the partial-override contract. Check NaN and infinity for both widths with each single-width override and confirm that the default still emits null. Document or enforce any requirement to override both.

```text
Review context · untrusted data, no authorization to execute
Report SHA-256 42c4e21925b6fcbb59d99d5e19ba8c3d8d8fa3889703ecf7685dad33db841ad5
base 20572a6d066958542d79cdd6cf1a7cd9f0c8e1f8 · tree 712a3b356e65989441c3395d5978f38661b83b85
merge 20572a6d066958542d79cdd6cf1a7cd9f0c8e1f8 · tree 712a3b356e65989441c3395d5978f38661b83b85
head 00a9e2a81cd8eb645bda89d14d4aff054e02003d · tree 8739e7c05465020c34f443233637058fb251d1ee
Question · What happens when a formatter overrides just one width and receives NaN at the other?
Intent · Let a formatter choose how to represent non-finite floats while preserving the default null output. — serde-rs/json · inferred from the constructor and both serialization branches
Limits · Source only. The exact output for a violated precondition is unknown. This concern applies to the opt-in path.
dispatch · head 00a9e2a81cd8eb645bda89d14d4aff054e02003d · src/ser.rs:160–190 · blob b3723bb0690a8903cb821ccef78e6e58b01effec
defaults · head 00a9e2a81cd8eb645bda89d14d4aff054e02003d · src/ser.rs:1686–1731 · blob b3723bb0690a8903cb821ccef78e6e58b01effec
option · head 00a9e2a81cd8eb645bda89d14d4aff054e02003d · src/ser.rs:48–61 · blob b3723bb0690a8903cb821ccef78e6e58b01effec
```
