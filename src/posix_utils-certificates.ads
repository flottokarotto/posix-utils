--  SPDX-License-Identifier: 0BSD

with Ada.Strings.Unbounded;
with GNAT.Sockets;
with Posix_Utils.Process;

--  Pure-Ada/SPARK X.509 certificates, key generation, PEM I/O, and signature verification
--  backed by the vendored SPARKTLS / SPARKx509 / SPARKTLSCrypto-Lite stack (no OpenSSL dependency).
package Posix_Utils.Certificates is

   Certificate_Error : exception;

   type Key_Algorithm is
     (Ed25519,
      ECDSA_P256,
      ECDSA_P384,
      ML_DSA_44,
      ML_DSA_65,
      ML_DSA_87);

   type Subject_Info is record
      Common_Name  : Ada.Strings.Unbounded.Unbounded_String :=
        Ada.Strings.Unbounded.Null_Unbounded_String;
      Organization : Ada.Strings.Unbounded.Unbounded_String :=
        Ada.Strings.Unbounded.Null_Unbounded_String;
   end record;

   type Cert_Options is record
      Algorithm       : Key_Algorithm := ECDSA_P256;
      Days            : Positive := 3650;
      Server_Auth_EKU : Boolean := True;
      DNS_Names       : Process.String_Vectors.Vector;
      IPv4_Addresses  : Process.String_Vectors.Vector;
   end record;

   procedure Generate_Keypair
     (Private_Key_Path : String;
      Public_Key_Path  : String := "";
      Algorithm        : Key_Algorithm := ECDSA_P256;
      Overwrite        : Boolean := True);

   procedure Extract_Public_Key
     (Private_Key_Path : String;
      Public_Key_Path  : String;
      Overwrite        : Boolean := True);

   procedure Generate_CA
     (Key_Path  : String;
      Cert_Path : String;
      Subject   : Subject_Info;
      Algorithm : Key_Algorithm := ECDSA_P256;
      Days      : Positive := 3650;
      Overwrite : Boolean := True);

   procedure Generate_Signed_Cert
     (CA_Key_Path  : String;
      CA_Cert_Path : String;
      Key_Path     : String;
      Cert_Path    : String;
      Subject      : Subject_Info;
      Options      : Cert_Options := (others => <>);
      Overwrite    : Boolean := True);

   function Get_Certificate_CN (Cert_Path : String) return String;

   function Matches_Hostname
     (Cert_Path : String;
      Hostname  : String := GNAT.Sockets.Host_Name) return Boolean;

   function Verify_Signed_By_CA
     (Cert_Path    : String;
      CA_Cert_Path : String) return Boolean;

end Posix_Utils.Certificates;
