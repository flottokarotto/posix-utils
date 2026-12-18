with SPARKNaCl; use SPARKNaCl;
with X509;
with SPARKTLS.HS_Pool;
with SPARKTLS_Reassembly;
with SPARKTLS.Handshake.Server_Msgs;

--  Certificate parsing and X.509 storage shared across protocol versions.
--  Version-specific builders and parsers live in Handshake.TLS12 and
--  Handshake.TLS13.
with RFLX.RFLX_Builtin_Types;
use type RFLX.RFLX_Builtin_Types.Index;
use type RFLX.RFLX_Builtin_Types.Length;

package SPARKTLS.Handshake.Certs
  with SPARK_Mode => On
is

   pragma Unevaluated_Use_Of_Old (Allow);
   --  Maximum accepted Certificate handshake message size.
   --  Header(4) + ListLen(3) + N * (CertLen(3) + Cert + Exts(2))
   --  with N up to Max_Pool_Size + 1 leaf, each cert <= Max_Cert_DER.
   Max_Cert_Msg : constant := 16#100000#;  --  1 MB safety cap

   --  RFC 5246 7.4.2 TLS 1.2 Certificate parser. Takes the complete
   --  handshake message bytes (4-byte header + cert_list_len(3) +
   --  entries). On wire-format errors, OK := False and Err := Decode_Error.
   --  X.509 parse failures leave OK = True but D.Peer_Leaf.Present = False,
   --  matching the TLS 1.3 parser's split between wire syntax and cert
   --  semantic validity.
   procedure Parse_Certificate_Chain_12
     (HC     : in out Engaged_Context;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      HS_Msg : in Byte_Seq;
      OK     : out Boolean;
      Err    : out Error_Code)
   with
     Pre  => HS_Msg'First = 0 and then HS_Msg'Length >= 7 and then HS_Msg'Length <= Max_Cert_Msg,
     Post =>
       Hash_Len (HC.Neg) = Hash_Len (HC.Neg'Old)
       and then (if HC.Cfg.Local'Old /= null then HC.Cfg.Local /= null)
       and then
         (if HC.Cfg.Local'Old /= null and then HC.Cfg.Local'Old.Has_Identity
          then HC.Cfg.Local /= null and then HC.Cfg.Local.Has_Identity)
       and then
         (if HC.Cfg.Local'Old /= null
            and then SPARKTLS.Handshake.Server_Msgs.Local_Config_Valid (HC.Cfg.Local'Old)
          then
            HC.Cfg.Local /= null
            and then SPARKTLS.Handshake.Server_Msgs.Local_Config_Valid (HC.Cfg.Local));

   --  Copy an RFLX leaf cert blob ONCE into D.Peer_Leaf.DER and parse directly
   --  into D.Peer_Leaf.Cert so Pool_Entry's predicate (including
   --  X509.Name_Constraints_Vetted) is proved at the hostile-input boundary.
   procedure Parse_And_Store_Peer_Leaf
     (Cert_RFLX : in     RFLX.RFLX_Builtin_Types.Bytes;
      D         : in out SPARKTLS.HS_Pool.HS_Data;
      C_Len     : in     N32)
   with
     Pre  =>
       Cert_RFLX'First = 1
       and then Cert_RFLX'Length = RFLX.RFLX_Builtin_Types.Length (C_Len)
       and then C_Len > 0
       and then C_Len <= N32 (Max_Cert_DER),
     Post =>
       D.Peer_Leaf.DER_Len = X509.N32 (C_Len)
       and then D.Peer_Int_Count = D.Peer_Int_Count'Old
       and then SPARKTLS_Reassembly.Used (D.Reasm) = SPARKTLS_Reassembly.Used (D.Reasm)'Old;

   --  Copy an RFLX intermediate cert blob ONCE into Target.DER and parse
   --  directly into Target.Cert, setting Target.Present iff parse succeeds.
   procedure Parse_And_Store_Intermediate
     (Cert_RFLX : in  RFLX.RFLX_Builtin_Types.Bytes;
      C_Len     : in  N32;
      Target    : out Pool_Entry;
      OK        : out Boolean)
   with
     Pre  =>
       Cert_RFLX'First = 1
       and then Cert_RFLX'Length = RFLX.RFLX_Builtin_Types.Length (C_Len)
       and then C_Len > 0
       and then C_Len <= N32 (Max_Cert_DER),
     Post => Target.Present = OK;

end SPARKTLS.Handshake.Certs;
