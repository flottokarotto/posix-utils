with Ada.Strings.Unbounded;
with GNAT.Sockets;
with Posix_Utils.Process;

--  Decoupled OpenSSL CLI helpers executed safely via fork/execvp without temp /tmp/cn files.
package Posix_Utils.OpenSSL is

   OpenSSL_Error : exception;

   type Subject_Info is record
      Common_Name  : Ada.Strings.Unbounded.Unbounded_String :=
        Ada.Strings.Unbounded.Null_Unbounded_String;
      Organization : Ada.Strings.Unbounded.Unbounded_String :=
        Ada.Strings.Unbounded.Null_Unbounded_String;
      Email        : Ada.Strings.Unbounded.Unbounded_String :=
        Ada.Strings.Unbounded.Null_Unbounded_String;
   end record;

   type Cert_Options is record
      Days         : Positive := 3650;
      Key_Bits     : Positive := 2048;
      Serial       : Positive := 1;
      DNS_Names    : Process.String_Vectors.Vector;
      IP_Addresses : Process.String_Vectors.Vector;
   end record;

   procedure Generate_RSA_Keypair
     (Key_Path : String;
      Bits     : Positive := 2048);

   procedure Extract_Public_Key
     (Private_Key_Path : String;
      Public_Key_Path  : String;
      PKCS1_Format     : Boolean := False);

   procedure Generate_CA
     (Key_Path : String;
      Cert_Path : String;
      Subject  : Subject_Info;
      Days     : Positive := 3650;
      Key_Bits : Positive := 2048);

   procedure Generate_Signed_Cert
     (CA_Key_Path  : String;
      CA_Cert_Path : String;
      Key_Path     : String;
      Cert_Path    : String;
      Subject      : Subject_Info;
      Options      : Cert_Options := (others => <>));

   function Get_Certificate_CN (Cert_Path : String) return String;

   function Matches_Hostname
     (Cert_Path : String;
      Hostname  : String := GNAT.Sockets.Host_Name) return Boolean;

end Posix_Utils.OpenSSL;
