--  SPDX-License-Identifier: 0BSD

with Ada.Characters.Handling;
with Ada.Directories;
with Ada.IO_Exceptions;
with Ada.Strings.Fixed;
with Ada.Text_IO;
with Cert_Builder;
with Key_Util;
with PEM_Util;
with SPARKTLS;
with SPARKTLS.Cert_Verify;
with SPARKTLS.Initialize;
with SPARKTLS.PEM;
with SPARKTLS.RBG;
with X509;

package body Posix_Utils.Certificates is

   use type SPARKTLS.RBG.RBG_Status;
   use type X509.N32;

   procedure Ensure_RBG_Ready is
      OK : Boolean := False;
   begin
      if SPARKTLS.RBG.Status = SPARKTLS.RBG.Ready then
         return;
      end if;

      SPARKTLS.Initialize (OK => OK, Mode => SPARKTLS.Non_FIPS);
      if not OK then
         raise Certificate_Error with "Failed to initialize SPARKTLS random bit generator";
      end if;
   end Ensure_RBG_Ready;

   function Map_Algorithm (Algo : Key_Algorithm) return Key_Util.Key_Algorithm is
   begin
      case Algo is
         when Ed25519    => return Key_Util.Algo_Ed25519;
         when ECDSA_P256 => return Key_Util.Algo_P256;
         when ECDSA_P384 => return Key_Util.Algo_P384;
         when ML_DSA_44  => return Key_Util.Algo_MLDSA44;
         when ML_DSA_65  => return Key_Util.Algo_MLDSA65;
         when ML_DSA_87  => return Key_Util.Algo_MLDSA87;
      end case;
   end Map_Algorithm;

   procedure Prepare_Output_Path (Path : String; Overwrite : Boolean) is
   begin
      if Path'Length = 0 then
         raise Invalid_Argument with "Output path cannot be empty";
      end if;
      if Ada.Directories.Exists (Path) then
         if Overwrite then
            Ada.Directories.Delete_File (Path);
         else
            raise Certificate_Error with "Output file already exists: '" & Path & "'";
         end if;
      end if;
   end Prepare_Output_Path;

   procedure Write_PEM
     (Path      : String;
      DER       : X509.Byte_Seq;
      Label     : String;
      Overwrite : Boolean)
   is
      OK : Boolean := False;
   begin
      Prepare_Output_Path (Path, Overwrite);
      PEM_Util.Write_PEM_File (Path => Path, DER => DER, Label => Label, OK => OK);
      if not OK then
         raise Certificate_Error with "Failed to write PEM file '" & Path & "'";
      end if;
   end Write_PEM;

   function Read_File_Contents (Path : String) return String is
      File   : Ada.Text_IO.File_Type;
      Result : Ada.Strings.Unbounded.Unbounded_String;
   begin
      begin
         Ada.Text_IO.Open (File => File, Mode => Ada.Text_IO.In_File, Name => Path);
      exception
         when Ada.IO_Exceptions.Name_Error =>
            raise Certificate_Error with "File not found: '" & Path & "'";
      end;

      while not Ada.Text_IO.End_Of_File (File) loop
         Ada.Strings.Unbounded.Append (Result, Ada.Text_IO.Get_Line (File));
         Ada.Strings.Unbounded.Append (Result, ASCII.LF);
         if Ada.Strings.Unbounded.Length (Result) > SPARKTLS.PEM.Max_PEM_Input then
            Ada.Text_IO.Close (File);
            raise Certificate_Error with "PEM file exceeds maximum size: '" & Path & "'";
         end if;
      end loop;

      Ada.Text_IO.Close (File);
      return Ada.Strings.Unbounded.To_String (Result);
   exception
      when others =>
         if Ada.Text_IO.Is_Open (File) then
            Ada.Text_IO.Close (File);
         end if;
         raise;
   end Read_File_Contents;

   procedure Load_Certificate_PEM
     (Cert_Path : String;
      DER_Buf   : out SPARKTLS.Cert_DER_Buf;
      DER_Len   : out X509.N32;
      Cert      : out X509.Certificate)
   is
      Content : constant String := Read_File_Contents (Cert_Path);
      Decoded : SPARKTLS.PEM.Decode_Result;
      Parsed  : Boolean := False;
   begin
      SPARKTLS.PEM.Decode
        (Input          => Content,
         Result         => Decoded,
         Expected_Label => SPARKTLS.PEM.Label_Certificate);
      if not Decoded.OK then
         raise Certificate_Error with "Failed to decode certificate PEM: '" & Cert_Path & "'";
      end if;

      DER_Buf := Decoded.DER;
      DER_Len := Decoded.DER_Len;

      X509.Parse (DER_Buf (0 .. DER_Len - 1), Cert, Parsed);
      if not Parsed or else not X509.Is_Valid (Cert) then
         raise Certificate_Error with "Failed to parse X.509 certificate: '" & Cert_Path & "'";
      end if;
   end Load_Certificate_PEM;

   function Span_To_String (DER : X509.Byte_Seq; S : X509.Span) return String is
   begin
      if not S.Present or else S.Last < S.First
        or else S.First < DER'First or else S.Last > DER'Last
      then
         return "";
      end if;

      declare
         Len : constant Natural := Natural (S.Last - S.First + 1);
         Out_Str : String (1 .. Len);
      begin
         for I in 0 .. Len - 1 loop
            Out_Str (I + 1) := Character'Val (Natural (DER (S.First + X509.N32 (I))));
         end loop;
         return Out_Str;
      end;
   end Span_To_String;

   procedure Fill_DN_Field
     (Src : String;
      Dst : out String;
      Len : out Natural;
      What : String)
   is
   begin
      Dst := [others => ASCII.NUL];
      if Src'Length > Dst'Length then
         raise Invalid_Argument with What & " exceeds maximum length";
      end if;
      Len := Src'Length;
      if Len > 0 then
         Dst (Dst'First .. Dst'First + Len - 1) := Src;
      end if;
   end Fill_DN_Field;

   function To_Cert_DN (Subject : Subject_Info) return Cert_Builder.DN is
      Result : Cert_Builder.DN;
      CN     : constant String := Ada.Strings.Unbounded.To_String (Subject.Common_Name);
      Org    : constant String := Ada.Strings.Unbounded.To_String (Subject.Organization);
   begin
      Fill_DN_Field (CN, Result.CN, Result.CN_Len, "Common_Name");
      Fill_DN_Field (Org, Result.Org, Result.Org_Len, "Organization");
      return Result;
   end To_Cert_DN;

   function Strip_CIDR (IP : String) return String is
      Slash : constant Natural := Ada.Strings.Fixed.Index (IP, "/");
   begin
      if Slash > IP'First then
         return IP (IP'First .. Slash - 1);
      end if;
      return IP;
   end Strip_CIDR;

   procedure Add_SAN
     (SANs      : in out Cert_Builder.SAN_Array;
      SAN_Count : in out Natural;
      Value     : String;
      Is_IP     : Boolean)
   is
      Clean : constant String :=
        (if Is_IP then Strip_CIDR (Value) else Ada.Characters.Handling.To_Lower (Value));
   begin
      if Clean'Length = 0 then
         return;
      end if;
      if SAN_Count >= Cert_Builder.Max_SANs then
         raise Invalid_Argument with "Too many SAN entries (maximum is 16)";
      end if;
      if Clean'Length > SANs (1).Name'Length then
         raise Invalid_Argument with "SAN entry exceeds maximum length";
      end if;

      SAN_Count := SAN_Count + 1;
      SANs (SAN_Count).Name := [others => ASCII.NUL];
      SANs (SAN_Count).Name (1 .. Clean'Length) := Clean;
      SANs (SAN_Count).Name_Len := Clean'Length;
      SANs (SAN_Count).Is_IP := Is_IP;
   end Add_SAN;

   procedure Generate_Keypair
     (Private_Key_Path : String;
      Public_Key_Path  : String := "";
      Algorithm        : Key_Algorithm := ECDSA_P256;
      Overwrite        : Boolean := True)
   is
      Priv_DER : X509.Byte_Seq (0 .. Key_Util.Max_Priv_DER - 1) := [others => 0];
      Priv_Len : X509.N32 := 0;
      SPKI_DER : X509.Byte_Seq (0 .. Key_Util.Max_SPKI_DER - 1) := [others => 0];
      SPKI_Len : X509.N32 := 0;
      OK       : Boolean := False;

      procedure Cleanup is
      begin
         Key_Util.Sanitize_Bytes (Priv_DER);
         Key_Util.Sanitize_Bytes (SPKI_DER);
      end Cleanup;
   begin
      if Private_Key_Path'Length = 0 then
         raise Invalid_Argument with "Private_Key_Path cannot be empty";
      end if;

      Ensure_RBG_Ready;

      Key_Util.Generate_Key
        (Algo     => Map_Algorithm (Algorithm),
         Priv_DER => Priv_DER,
         Priv_Len => Priv_Len,
         SPKI_DER => SPKI_DER,
         SPKI_Len => SPKI_Len,
         OK       => OK);

      if not OK or else Priv_Len = 0 or else SPKI_Len = 0 then
         Cleanup;
         raise Certificate_Error with "Keypair generation failed";
      end if;

      Write_PEM
        (Path      => Private_Key_Path,
         DER       => Priv_DER (0 .. Priv_Len - 1),
         Label     => "PRIVATE KEY",
         Overwrite => Overwrite);

      if Public_Key_Path'Length > 0 then
         Write_PEM
           (Path      => Public_Key_Path,
            DER       => SPKI_DER (0 .. SPKI_Len - 1),
            Label     => "PUBLIC KEY",
            Overwrite => Overwrite);
      end if;

      Cleanup;
   exception
      when others =>
         Cleanup;
         raise;
   end Generate_Keypair;

   procedure Extract_Public_Key
     (Private_Key_Path : String;
      Public_Key_Path  : String;
      Overwrite        : Boolean := True)
   is
      Key : Key_Util.Private_Key;
   begin
      if Private_Key_Path'Length = 0 or else Public_Key_Path'Length = 0 then
         raise Invalid_Argument with "Key paths cannot be empty";
      end if;

      Key_Util.Load_Private_Key (Path => Private_Key_Path, Key => Key);
      if not Key.Valid or else Key.SPKI_Len = 0 then
         Key_Util.Sanitize (Key);
         raise Certificate_Error
           with "Failed to load private key '" & Private_Key_Path & "'";
      end if;

      Write_PEM
        (Path      => Public_Key_Path,
         DER       => Key.SPKI (0 .. Key.SPKI_Len - 1),
         Label     => "PUBLIC KEY",
         Overwrite => Overwrite);

      Key_Util.Sanitize (Key);
   exception
      when others =>
         Key_Util.Sanitize (Key);
         raise;
   end Extract_Public_Key;

   procedure Generate_CA
     (Key_Path  : String;
      Cert_Path : String;
      Subject   : Subject_Info;
      Algorithm : Key_Algorithm := ECDSA_P256;
      Days      : Positive := 3650;
      Overwrite : Boolean := True)
   is
      Priv_DER : X509.Byte_Seq (0 .. Key_Util.Max_Priv_DER - 1) := [others => 0];
      Priv_Len : X509.N32 := 0;
      SPKI_DER : X509.Byte_Seq (0 .. Key_Util.Max_SPKI_DER - 1) := [others => 0];
      SPKI_Len : X509.N32 := 0;
      Key_OK   : Boolean := False;
      Params   : Cert_Builder.Cert_Params;
      Cert_DER : Cert_Builder.Cert_DER_Buf := [others => 0];
      Cert_Len : X509.N32 := 0;
      Cert_OK  : Boolean := False;

      procedure Cleanup is
      begin
         Key_Util.Sanitize_Bytes (Priv_DER);
         Key_Util.Sanitize_Bytes (SPKI_DER);
         Key_Util.Sanitize (Params.Key);
      end Cleanup;
   begin
      if Key_Path'Length = 0 or else Cert_Path'Length = 0 then
         raise Invalid_Argument with "Key_Path and Cert_Path cannot be empty";
      end if;

      Ensure_RBG_Ready;

      Key_Util.Generate_Key
        (Algo     => Map_Algorithm (Algorithm),
         Priv_DER => Priv_DER,
         Priv_Len => Priv_Len,
         SPKI_DER => SPKI_DER,
         SPKI_Len => SPKI_Len,
         OK       => Key_OK);

      if not Key_OK or else Priv_Len = 0 or else SPKI_Len = 0 then
         Cleanup;
         raise Certificate_Error with "Failed to generate CA keypair";
      end if;

      Key_Util.Load_Private_Key_DER (Priv_DER (0 .. Priv_Len - 1), Params.Key);
      if not Params.Key.Valid then
         Cleanup;
         raise Certificate_Error with "Failed to load generated CA key";
      end if;

      Params.Subject := To_Cert_DN (Subject);
      Params.Issuer := Params.Subject;
      Params.SPKI := SPKI_DER;
      Params.SPKI_Len := SPKI_Len;
      Params.Is_CA := True;
      Params.Has_EKU_Server_Auth := False;
      Params.Valid_Days := Days;

      Cert_Builder.Build_Certificate
        (Params   => Params,
         Cert_DER => Cert_DER,
         Cert_Len => Cert_Len,
         OK       => Cert_OK);

      if not Cert_OK or else Cert_Len = 0 then
         Cleanup;
         raise Certificate_Error with "Failed to build CA certificate";
      end if;

      Write_PEM
        (Path      => Key_Path,
         DER       => Priv_DER (0 .. Priv_Len - 1),
         Label     => "PRIVATE KEY",
         Overwrite => Overwrite);

      Write_PEM
        (Path      => Cert_Path,
         DER       => Cert_DER (0 .. Cert_Len - 1),
         Label     => "CERTIFICATE",
         Overwrite => Overwrite);

      Cleanup;
   exception
      when others =>
         Cleanup;
         raise;
   end Generate_CA;

   procedure Generate_Signed_Cert
     (CA_Key_Path  : String;
      CA_Cert_Path : String;
      Key_Path     : String;
      Cert_Path    : String;
      Subject      : Subject_Info;
      Options      : Cert_Options := (others => <>);
      Overwrite    : Boolean := True)
   is
      CA_DER_Buf : SPARKTLS.Cert_DER_Buf := [others => 0];
      CA_DER_Len : X509.N32 := 0;
      CA_Cert    : X509.Certificate;

      Priv_DER : X509.Byte_Seq (0 .. Key_Util.Max_Priv_DER - 1) := [others => 0];
      Priv_Len : X509.N32 := 0;
      SPKI_DER : X509.Byte_Seq (0 .. Key_Util.Max_SPKI_DER - 1) := [others => 0];
      SPKI_Len : X509.N32 := 0;
      Key_OK   : Boolean := False;

      Params   : Cert_Builder.Cert_Params;
      Cert_DER : Cert_Builder.Cert_DER_Buf := [others => 0];
      Cert_Len : X509.N32 := 0;
      Cert_OK  : Boolean := False;

      procedure Cleanup is
      begin
         Key_Util.Sanitize_Bytes (Priv_DER);
         Key_Util.Sanitize_Bytes (SPKI_DER);
         Key_Util.Sanitize (Params.Key);
      end Cleanup;
   begin
      if CA_Key_Path'Length = 0 or else CA_Cert_Path'Length = 0
        or else Key_Path'Length = 0 or else Cert_Path'Length = 0
      then
         raise Invalid_Argument with "Certificate and key paths cannot be empty";
      end if;

      Ensure_RBG_Ready;

      Load_Certificate_PEM (CA_Cert_Path, CA_DER_Buf, CA_DER_Len, CA_Cert);

      Key_Util.Load_Private_Key (Path => CA_Key_Path, Key => Params.Key);
      if not Params.Key.Valid then
         Cleanup;
         raise Certificate_Error with "Failed to load CA private key '" & CA_Key_Path & "'";
      end if;

      Key_Util.Generate_Key
        (Algo     => Map_Algorithm (Options.Algorithm),
         Priv_DER => Priv_DER,
         Priv_Len => Priv_Len,
         SPKI_DER => SPKI_DER,
         SPKI_Len => SPKI_Len,
         OK       => Key_OK);

      if not Key_OK or else Priv_Len = 0 or else SPKI_Len = 0 then
         Cleanup;
         raise Certificate_Error with "Failed to generate leaf keypair";
      end if;

      Params.Subject := To_Cert_DN (Subject);
      Fill_DN_Field
        (Span_To_String (CA_DER_Buf (0 .. CA_DER_Len - 1), X509.Subject_CN (CA_Cert)),
         Params.Issuer.CN,
         Params.Issuer.CN_Len,
         "CA Common_Name");
      Fill_DN_Field
        (Span_To_String (CA_DER_Buf (0 .. CA_DER_Len - 1), X509.Subject_Org (CA_Cert)),
         Params.Issuer.Org,
         Params.Issuer.Org_Len,
         "CA Organization");

      Params.SPKI := SPKI_DER;
      Params.SPKI_Len := SPKI_Len;
      Params.Is_CA := False;
      Params.Has_EKU_Server_Auth := Options.Server_Auth_EKU;
      Params.Valid_Days := Options.Days;

      for Name of Options.DNS_Names loop
         Add_SAN (Params.SANs, Params.SAN_Count, Name, Is_IP => False);
      end loop;
      for IP of Options.IPv4_Addresses loop
         Add_SAN (Params.SANs, Params.SAN_Count, IP, Is_IP => True);
      end loop;

      Cert_Builder.Set_Issuer_Key_ID
        (Params => Params,
         CA_DER => CA_DER_Buf (0 .. CA_DER_Len - 1),
         CA     => CA_Cert);

      Cert_Builder.Build_Certificate
        (Params   => Params,
         Cert_DER => Cert_DER,
         Cert_Len => Cert_Len,
         OK       => Cert_OK);

      if not Cert_OK or else Cert_Len = 0 then
         Cleanup;
         raise Certificate_Error with "Failed to build signed certificate";
      end if;

      Write_PEM
        (Path      => Key_Path,
         DER       => Priv_DER (0 .. Priv_Len - 1),
         Label     => "PRIVATE KEY",
         Overwrite => Overwrite);

      Write_PEM
        (Path      => Cert_Path,
         DER       => Cert_DER (0 .. Cert_Len - 1),
         Label     => "CERTIFICATE",
         Overwrite => Overwrite);

      Cleanup;
   exception
      when others =>
         Cleanup;
         raise;
   end Generate_Signed_Cert;

   function Get_Certificate_CN (Cert_Path : String) return String is
      DER_Buf : SPARKTLS.Cert_DER_Buf := [others => 0];
      DER_Len : X509.N32 := 0;
      Cert    : X509.Certificate;
   begin
      if Cert_Path'Length = 0 or else not Ada.Directories.Exists (Cert_Path) then
         return "";
      end if;

      Load_Certificate_PEM (Cert_Path, DER_Buf, DER_Len, Cert);
      return Span_To_String (DER_Buf (0 .. DER_Len - 1), X509.Subject_CN (Cert));
   end Get_Certificate_CN;

   function Matches_Hostname
     (Cert_Path : String;
      Hostname  : String := GNAT.Sockets.Host_Name) return Boolean
   is
      DER_Buf : SPARKTLS.Cert_DER_Buf := [others => 0];
      DER_Len : X509.N32 := 0;
      Cert    : X509.Certificate;
   begin
      if Hostname'Length = 0 or else Cert_Path'Length = 0
        or else not Ada.Directories.Exists (Cert_Path)
      then
         return False;
      end if;

      Load_Certificate_PEM (Cert_Path, DER_Buf, DER_Len, Cert);
      return X509.Matches_Hostname (Cert, DER_Buf (0 .. DER_Len - 1), Hostname);
   end Matches_Hostname;

   function Verify_Signed_By_CA
     (Cert_Path    : String;
      CA_Cert_Path : String) return Boolean
   is
      Leaf_DER_Buf : SPARKTLS.Cert_DER_Buf := [others => 0];
      Leaf_DER_Len : X509.N32 := 0;
      Leaf_Cert    : X509.Certificate;

      CA_DER_Buf   : SPARKTLS.Cert_DER_Buf := [others => 0];
      CA_DER_Len   : X509.N32 := 0;
      CA_Cert      : X509.Certificate;
   begin
      Load_Certificate_PEM (Cert_Path, Leaf_DER_Buf, Leaf_DER_Len, Leaf_Cert);
      Load_Certificate_PEM (CA_Cert_Path, CA_DER_Buf, CA_DER_Len, CA_Cert);

      return SPARKTLS.Cert_Verify.Verify_Cert_Signature
        (Cert_DER => Leaf_DER_Buf (0 .. Leaf_DER_Len - 1),
         Cert     => Leaf_Cert,
         Issuer   => CA_Cert);
   end Verify_Signed_By_CA;

end Posix_Utils.Certificates;
