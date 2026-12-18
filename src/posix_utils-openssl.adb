with Ada.Characters.Handling;
with Ada.Directories;
with Ada.Strings;
with Ada.Strings.Fixed;
with Ada.Text_IO;

package body Posix_Utils.OpenSSL is

   use type Ada.Strings.Unbounded.Unbounded_String;

   procedure Run_OpenSSL (Args : Process.Argument_List) is
      Res : constant Process.Command_Result := Process.Spawn ("openssl", Args);
   begin
      if not Process.Succeeded (Res) then
         declare
            Err : constant String :=
              Ada.Strings.Fixed.Trim
                (Ada.Strings.Unbounded.To_String (Res.Stderr), Ada.Strings.Both);
         begin
            raise OpenSSL_Error
              with "openssl failed (exit" & Integer'Image (Res.Exit_Code) & ")" &
              (if Err'Length > 0 then ": " & Err else "");
         end;
      end if;
   exception
      when Process.Process_Error =>
         raise OpenSSL_Error with "Failed to execute openssl";
   end Run_OpenSSL;

   function Sanitize_Subject_Value (Val : String) return String is
   begin
      for C of Val loop
         if C = '/' or else C = ASCII.NUL or else C = ASCII.LF or else C = ASCII.CR then
            raise Invalid_Argument with "Invalid character in X.509 subject field";
         end if;
      end loop;
      return Val;
   end Sanitize_Subject_Value;

   function Format_Subject (Subject : Subject_Info) return String is
      Result : Ada.Strings.Unbounded.Unbounded_String;
   begin
      if Subject.Common_Name /= Ada.Strings.Unbounded.Null_Unbounded_String then
         Ada.Strings.Unbounded.Append
           (Result,
            "/CN=" & Sanitize_Subject_Value
              (Ada.Strings.Unbounded.To_String (Subject.Common_Name)));
      end if;
      if Subject.Organization /= Ada.Strings.Unbounded.Null_Unbounded_String then
         Ada.Strings.Unbounded.Append
           (Result,
            "/O=" & Sanitize_Subject_Value
              (Ada.Strings.Unbounded.To_String (Subject.Organization)));
      end if;
      if Subject.Email /= Ada.Strings.Unbounded.Null_Unbounded_String then
         Ada.Strings.Unbounded.Append
           (Result,
            "/emailAddress=" & Sanitize_Subject_Value
              (Ada.Strings.Unbounded.To_String (Subject.Email)));
      end if;

      if Result = Ada.Strings.Unbounded.Null_Unbounded_String then
         return "/CN=localhost";
      end if;
      return Ada.Strings.Unbounded.To_String (Result);
   end Format_Subject;

   function Positive_Image (V : Positive) return String is
   begin
      return Ada.Strings.Fixed.Trim (Positive'Image (V), Ada.Strings.Both);
   end Positive_Image;

   function Strip_CIDR (IP : String) return String is
      Slash : constant Natural := Ada.Strings.Fixed.Index (IP, "/");
   begin
      if Slash > IP'First then
         return IP (IP'First .. Slash - 1);
      end if;
      return IP;
   end Strip_CIDR;

   procedure Delete_If_Exists (Path : String) is
   begin
      if Ada.Directories.Exists (Path) then
         Ada.Directories.Delete_File (Path);
      end if;
   exception
      when others =>
         null;
   end Delete_If_Exists;

   procedure Generate_RSA_Keypair
     (Key_Path : String;
      Bits     : Positive := 2048)
   is
      Args : Process.Argument_List;
   begin
      if Key_Path'Length = 0 then
         raise Invalid_Argument with "Key_Path cannot be empty";
      end if;
      Args.Append ("genrsa");
      Args.Append ("-out");
      Args.Append (Key_Path);
      Args.Append (Positive_Image (Bits));
      Run_OpenSSL (Args);
   end Generate_RSA_Keypair;

   procedure Extract_Public_Key
     (Private_Key_Path : String;
      Public_Key_Path  : String;
      PKCS1_Format     : Boolean := False)
   is
      Args : Process.Argument_List;
   begin
      if Private_Key_Path'Length = 0 or else Public_Key_Path'Length = 0 then
         raise Invalid_Argument with "Key paths cannot be empty";
      end if;
      Args.Append ("rsa");
      Args.Append ("-in");
      Args.Append (Private_Key_Path);
      if PKCS1_Format then
         Args.Append ("-RSAPublicKey_out");
      else
         Args.Append ("-pubout");
      end if;
      Args.Append ("-out");
      Args.Append (Public_Key_Path);
      Run_OpenSSL (Args);
   end Extract_Public_Key;

   procedure Generate_CA
     (Key_Path  : String;
      Cert_Path : String;
      Subject   : Subject_Info;
      Days      : Positive := 3650;
      Key_Bits  : Positive := 2048)
   is
      Args : Process.Argument_List;
   begin
      if Key_Path'Length = 0 or else Cert_Path'Length = 0 then
         raise Invalid_Argument with "Key_Path and Cert_Path cannot be empty";
      end if;
      Args.Append ("req");
      Args.Append ("-x509");
      Args.Append ("-new");
      Args.Append ("-nodes");
      Args.Append ("-sha256");
      Args.Append ("-newkey");
      Args.Append ("rsa:" & Positive_Image (Key_Bits));
      Args.Append ("-keyout");
      Args.Append (Key_Path);
      Args.Append ("-out");
      Args.Append (Cert_Path);
      Args.Append ("-days");
      Args.Append (Positive_Image (Days));
      Args.Append ("-subj");
      Args.Append (Format_Subject (Subject));
      Args.Append ("-addext");
      Args.Append ("basicConstraints=critical,CA:TRUE");
      Args.Append ("-addext");
      Args.Append ("keyUsage=critical,keyCertSign,cRLSign");
      Args.Append ("-addext");
      Args.Append ("subjectKeyIdentifier=hash");
      Run_OpenSSL (Args);
   end Generate_CA;

   procedure Generate_Signed_Cert
     (CA_Key_Path  : String;
      CA_Cert_Path : String;
      Key_Path     : String;
      Cert_Path    : String;
      Subject      : Subject_Info;
      Options      : Cert_Options := (others => <>))
   is
      CSR_Path : constant String := Cert_Path & ".tmp.csr";
      Ext_Path : constant String := Cert_Path & ".tmp.ext";
      Ext_File : Ada.Text_IO.File_Type;

      procedure Cleanup is
      begin
         if Ada.Text_IO.Is_Open (Ext_File) then
            Ada.Text_IO.Close (Ext_File);
         end if;
         Delete_If_Exists (CSR_Path);
         Delete_If_Exists (Ext_Path);
      end Cleanup;
   begin
      if CA_Key_Path'Length = 0 or else CA_Cert_Path'Length = 0
        or else Key_Path'Length = 0 or else Cert_Path'Length = 0
      then
         raise Invalid_Argument with "Certificate and key paths cannot be empty";
      end if;

      Generate_RSA_Keypair (Key_Path => Key_Path, Bits => Options.Key_Bits);

      declare
         CSR_Args : Process.Argument_List;
      begin
         CSR_Args.Append ("req");
         CSR_Args.Append ("-new");
         CSR_Args.Append ("-sha256");
         CSR_Args.Append ("-key");
         CSR_Args.Append (Key_Path);
         CSR_Args.Append ("-subj");
         CSR_Args.Append (Format_Subject (Subject));
         CSR_Args.Append ("-out");
         CSR_Args.Append (CSR_Path);
         Run_OpenSSL (CSR_Args);
      end;

      Ada.Text_IO.Create (File => Ext_File, Mode => Ada.Text_IO.Out_File, Name => Ext_Path);
      Ada.Text_IO.Put_Line (Ext_File, "authorityKeyIdentifier=keyid,issuer");
      Ada.Text_IO.Put_Line (Ext_File, "basicConstraints=CA:FALSE");
      Ada.Text_IO.Put_Line
        (Ext_File,
         "keyUsage=digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment");

      if not Options.DNS_Names.Is_Empty or else not Options.IP_Addresses.Is_Empty then
         Ada.Text_IO.Put_Line (Ext_File, "subjectAltName=@alt_names");
         Ada.Text_IO.Put_Line (Ext_File, "[alt_names]");
         declare
            Idx : Positive := 1;
         begin
            for Name of Options.DNS_Names loop
               if Name'Length > 0 then
                  Ada.Text_IO.Put_Line
                    (Ext_File,
                     "DNS." & Positive_Image (Idx) & " = " &
                     Ada.Characters.Handling.To_Lower (Name));
                  Idx := Idx + 1;
               end if;
            end loop;
         end;
         declare
            Idx : Positive := 1;
         begin
            for IP of Options.IP_Addresses loop
               declare
                  Clean_IP : constant String := Strip_CIDR (IP);
               begin
                  if Clean_IP'Length > 0 then
                     Ada.Text_IO.Put_Line
                       (Ext_File,
                        "IP." & Positive_Image (Idx) & " = " & Clean_IP);
                     Idx := Idx + 1;
                  end if;
               end;
            end loop;
         end;
      end if;
      Ada.Text_IO.Close (Ext_File);

      declare
         Sign_Args : Process.Argument_List;
      begin
         Sign_Args.Append ("x509");
         Sign_Args.Append ("-req");
         Sign_Args.Append ("-sha256");
         Sign_Args.Append ("-days");
         Sign_Args.Append (Positive_Image (Options.Days));
         Sign_Args.Append ("-in");
         Sign_Args.Append (CSR_Path);
         Sign_Args.Append ("-CA");
         Sign_Args.Append (CA_Cert_Path);
         Sign_Args.Append ("-CAkey");
         Sign_Args.Append (CA_Key_Path);
         Sign_Args.Append ("-set_serial");
         Sign_Args.Append (Positive_Image (Options.Serial));
         Sign_Args.Append ("-out");
         Sign_Args.Append (Cert_Path);
         Sign_Args.Append ("-extfile");
         Sign_Args.Append (Ext_Path);
         Run_OpenSSL (Sign_Args);
      end;

      Cleanup;
   exception
      when others =>
         Cleanup;
         raise;
   end Generate_Signed_Cert;

   function Get_Certificate_CN (Cert_Path : String) return String is
      Args : Process.Argument_List;
      Res  : Process.Command_Result;
   begin
      if Cert_Path'Length = 0 or else not Ada.Directories.Exists (Cert_Path) then
         return "";
      end if;

      Args.Append ("x509");
      Args.Append ("-noout");
      Args.Append ("-subject");
      Args.Append ("-nameopt");
      Args.Append ("sep_multiline,utf8");
      Args.Append ("-in");
      Args.Append (Cert_Path);

      Res := Process.Spawn ("openssl", Args);
      if not Process.Succeeded (Res) then
         raise OpenSSL_Error
           with "openssl x509 failed for '" & Cert_Path & "': " &
           Ada.Strings.Unbounded.To_String (Res.Stderr);
      end if;

      declare
         Output : constant String := Ada.Strings.Unbounded.To_String (Res.Stdout);
         Start  : Positive := Output'First;
      begin
         while Start <= Output'Last loop
            declare
               NL       : constant Natural :=
                 Ada.Strings.Fixed.Index (Output, [1 => ASCII.LF], From => Start);
               Line_End : constant Natural := (if NL = 0 then Output'Last else NL - 1);
               Line     : constant String :=
                 Ada.Strings.Fixed.Trim
                   (Output (Start .. Line_End), Ada.Strings.Both);
            begin
               if Line'Length >= 3 and then Line (Line'First .. Line'First + 2) = "CN=" then
                  return Line (Line'First + 3 .. Line'Last);
               end if;
               exit when NL = 0;
               Start := NL + 1;
            end;
         end loop;
      end;

      return "";
   end Get_Certificate_CN;

   function Matches_Hostname
     (Cert_Path : String;
      Hostname  : String := GNAT.Sockets.Host_Name) return Boolean
   is
      CN : constant String := Get_Certificate_CN (Cert_Path);
   begin
      return CN'Length > 0 and then
        Ada.Characters.Handling.To_Lower (CN) =
        Ada.Characters.Handling.To_Lower (Hostname);
   end Matches_Hostname;

end Posix_Utils.OpenSSL;
