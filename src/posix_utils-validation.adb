--  SPDX-License-Identifier: 0BSD

with Ada.Directories;
with Ada.Strings.Fixed;

package body Posix_Utils.Validation is

   function Is_Digit (C : Character) return Boolean is (C in '0' .. '9');

   function Is_Hex_Digit (C : Character) return Boolean is
     (C in '0' .. '9' or else C in 'a' .. 'f' or else C in 'A' .. 'F');

   function Parse_Bounded_Decimal
     (S   : String;
      Max : Natural) return Boolean
   is
      Val : Natural := 0;
   begin
      if S'Length = 0 or else S'Length > 3 then
         return False;
      end if;
      if S'Length > 1 and then S (S'First) = '0' then
         return False;
      end if;
      for Ch of S loop
         if not Is_Digit (Ch) then
            return False;
         end if;
         Val := Val * 10 + (Character'Pos (Ch) - Character'Pos ('0'));
      end loop;
      return Val <= Max;
   end Parse_Bounded_Decimal;

   function Is_Valid_IPv4 (Input : String) return Boolean is
      Start  : Positive := Input'First;
      Groups : Natural := 0;
   begin
      if Input'Length < 7 or else Input'Length > 15 then
         return False;
      end if;

      for I in Input'Range loop
         if Input (I) = '.' then
            if I = Start then
               return False;
            end if;
            if not Parse_Bounded_Decimal (Input (Start .. I - 1), 255) then
               return False;
            end if;
            Groups := Groups + 1;
            Start := I + 1;
         end if;
      end loop;

      if Groups /= 3 or else Start > Input'Last then
         return False;
      end if;
      return Parse_Bounded_Decimal (Input (Start .. Input'Last), 255);
   end Is_Valid_IPv4;

   function Is_Valid_IPv4_CIDR (Input : String) return Boolean is
      Slash : constant Natural := Ada.Strings.Fixed.Index (Input, "/");
   begin
      if Slash <= Input'First or else Slash >= Input'Last then
         return False;
      end if;
      return Is_Valid_IPv4 (Input (Input'First .. Slash - 1))
        and then Parse_Bounded_Decimal (Input (Slash + 1 .. Input'Last), 32);
   end Is_Valid_IPv4_CIDR;

   function Is_Valid_IPv6 (Input : String) return Boolean is
      --  Strip optional zone id? Strict IPv6 validation rejects %zone unless desired;
      --  standard IPv6 addresses contain only hex digits, ':', and optional trailing IPv4.
      Len         : constant Natural := Input'Length;
      Pos         : Positive;
      Groups      : Natural := 0;
      Double_Pos  : Natural := 0;
      Has_IPv4    : Boolean := False;
   begin
      if Len < 2 or else Len > 45 then
         return False;
      end if;

      --  Cannot start or end with a single ':'
      if Input (Input'First) = ':' then
         if Len < 2 or else Input (Input'First + 1) /= ':' then
            return False;
         end if;
      end if;
      if Input (Input'Last) = ':' then
         if Len < 2 or else Input (Input'Last - 1) /= ':' then
            return False;
         end if;
      end if;

      Pos := Input'First;
      while Pos <= Input'Last loop
         if Input (Pos) = ':' then
            if Pos < Input'Last and then Input (Pos + 1) = ':' then
               if Double_Pos /= 0 then
                  return False; -- At most one "::"
               end if;
               Double_Pos := Pos;
               Pos := Pos + 2;
               --  Reject ":::"
               if Pos <= Input'Last and then Input (Pos) = ':' then
                  return False;
               end if;
            else
               Pos := Pos + 1;
               if Pos <= Input'Last and then Input (Pos) = ':' then
                  return False;
               end if;
            end if;
         else
            declare
               Seg_Start : constant Positive := Pos;
               Has_Dot   : Boolean := False;
            begin
               while Pos <= Input'Last and then Input (Pos) /= ':' loop
                  if Input (Pos) = '.' then
                     Has_Dot := True;
                  elsif not Is_Hex_Digit (Input (Pos)) then
                     return False;
                  end if;
                  Pos := Pos + 1;
               end loop;

               declare
                  Seg : constant String := Input (Seg_Start .. Pos - 1);
               begin
                  if Has_Dot then
                     --  Embedded IPv4 must be the final segment
                     if Pos <= Input'Last then
                        return False;
                     end if;
                     if not Is_Valid_IPv4 (Seg) then
                        return False;
                     end if;
                     Groups := Groups + 2;
                     Has_IPv4 := True;
                  else
                     if Seg'Length = 0 or else Seg'Length > 4 then
                        return False;
                     end if;
                     Groups := Groups + 1;
                  end if;
               end;
            end;
         end if;
      end loop;

      pragma Unreferenced (Has_IPv4);

      if Double_Pos /= 0 then
         return Groups < 8;
      else
         return Groups = 8;
      end if;
   end Is_Valid_IPv6;

   function Is_Valid_IPv6_CIDR (Input : String) return Boolean is
      Slash : constant Natural := Ada.Strings.Fixed.Index (Input, "/");
   begin
      if Slash <= Input'First or else Slash >= Input'Last then
         return False;
      end if;
      return Is_Valid_IPv6 (Input (Input'First .. Slash - 1))
        and then Parse_Bounded_Decimal (Input (Slash + 1 .. Input'Last), 128);
   end Is_Valid_IPv6_CIDR;

   function Is_Alnum (C : Character) return Boolean is
     (C in 'a' .. 'z' or else C in 'A' .. 'Z' or else C in '0' .. '9');

   function Is_Valid_Hostname (Input : String) return Boolean is
      Label_Start : Positive;
   begin
      if Input'Length = 0 or else Input'Length > 253 then
         return False;
      end if;

      Label_Start := Input'First;
      for I in Input'Range loop
         if Input (I) = '.' then
            declare
               Label_Len : constant Natural := I - Label_Start;
            begin
               if Label_Len = 0 or else Label_Len > 63 then
                  return False;
               end if;
               if Input (Label_Start) = '-' or else Input (I - 1) = '-' then
                  return False;
               end if;
               Label_Start := I + 1;
            end;
         elsif not (Is_Alnum (Input (I)) or else Input (I) = '-') then
            return False;
         end if;
      end loop;

      declare
         Last_Len : constant Natural := Input'Last - Label_Start + 1;
      begin
         if Last_Len = 0 or else Last_Len > 63 then
            return False;
         end if;
         if Input (Label_Start) = '-' or else Input (Input'Last) = '-' then
            return False;
         end if;
      end;

      return True;
   end Is_Valid_Hostname;

   function Is_Valid_Email (Input : String) return Boolean is
      At_Pos : constant Natural := Ada.Strings.Fixed.Index (Input, "@");
   begin
      if At_Pos <= Input'First or else At_Pos >= Input'Last then
         return False;
      end if;
      if Input'Length > 254 then
         return False;
      end if;

      declare
         Local  : constant String := Input (Input'First .. At_Pos - 1);
         Domain : constant String := Input (At_Pos + 1 .. Input'Last);
      begin
         if Local'Length = 0 or else Local'Length > 64 then
            return False;
         end if;
         if Local (Local'First) = '.' or else Local (Local'Last) = '.' then
            return False;
         end if;

         for I in Local'Range loop
            declare
               C : constant Character := Local (I);
            begin
               if C = '.' then
                  if I < Local'Last and then Local (I + 1) = '.' then
                     return False;
                  end if;
               elsif not (Is_Alnum (C) or else C in '!' | '#' | '$' | '%' | '&' | ''' |
                            '*' | '+' | '-' | '/' | '=' | '?' | '^' | '_' | '`' | '{' | '|' | '}' | '~')
               then
                  return False;
               end if;
            end;
         end loop;

         if Ada.Strings.Fixed.Index (Domain, ".") = 0 then
            return False;
         end if;
         return Is_Valid_Hostname (Domain);
      end;
   end Is_Valid_Email;

   function Is_Valid_Timezone
     (Input         : String;
      Check_Exists  : Boolean := True;
      Zoneinfo_Root : String := "/usr/share/zoneinfo") return Boolean
   is
      use all type Ada.Directories.File_Kind;
   begin
      if Input'Length = 0 or else Input'Length > 128 then
         return False;
      end if;
      if Input (Input'First) = '/' or else Input (Input'Last) = '/' then
         return False;
      end if;
      if Ada.Strings.Fixed.Index (Input, "..") /= 0 or else
         Ada.Strings.Fixed.Index (Input, "//") /= 0
      then
         return False;
      end if;

      for C of Input loop
         if not (Is_Alnum (C) or else C in '/' | '_' | '+' | '-') then
            return False;
         end if;
      end loop;

      if Check_Exists then
         declare
            Full : constant String := Zoneinfo_Root & "/" & Input;
         begin
            return Ada.Directories.Exists (Full)
              and then Ada.Directories.Kind (Full) = Ordinary_File;
         exception
            when others =>
               return False;
         end;
      end if;

      return True;
   end Is_Valid_Timezone;

end Posix_Utils.Validation;
