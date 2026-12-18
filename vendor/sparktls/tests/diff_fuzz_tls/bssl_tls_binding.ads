with Interfaces;   use Interfaces;
with Interfaces.C; use Interfaces.C;
with System;

package BSSL_TLS_Binding is

   type Peer_Handle is new System.Address;
   Null_Peer : constant Peer_Handle := Peer_Handle (System.Null_Address);

   TLS_1_2_Wire : constant Unsigned_16 := 16#0303#;
   TLS_1_3_Wire : constant Unsigned_16 := 16#0304#;

   function Peer_New
     (Is_Server        : int;
      Min_Ver          : Unsigned_16;
      Max_Ver          : Unsigned_16;
      Cert_Path        : char_array;
      Key_Path         : char_array;
      CA_Path          : char_array;
      Req_Client_Cert  : int;
      Enable_PQ        : int;
      SNI              : char_array;
      ALPN             : System.Address;
      ALPN_Len         : size_t;
      Use_Ticket_Cache : int) return Peer_Handle
   with Import, Convention => C, External_Name => "bssl_peer_new";

   function Peer_New_Resuming
     (Prev_Client : Peer_Handle;
      SNI         : char_array) return Peer_Handle
   with Import, Convention => C, External_Name => "bssl_peer_new_resuming";

   function Server_New_Same_Ctx
     (Prev_Server : Peer_Handle) return Peer_Handle
   with Import, Convention => C, External_Name => "bssl_server_new_same_ctx";

   procedure Peer_Free (P : Peer_Handle)
   with Import, Convention => C, External_Name => "bssl_peer_free";

   function Peer_Feed
     (P    : Peer_Handle;
      Data : System.Address;
      Len  : size_t) return int
   with Import, Convention => C, External_Name => "bssl_peer_feed";

   function Peer_Drain
     (P       : Peer_Handle;
      Out_Buf : System.Address;
      Max_Len : size_t) return size_t
   with Import, Convention => C, External_Name => "bssl_peer_drain";

   function Peer_Step_Handshake
     (P         : Peer_Handle;
      Out_Err   : access Unsigned_32;
      Out_Alert : access int) return int
   with Import, Convention => C, External_Name => "bssl_peer_step_handshake";

   function Peer_Write
     (P    : Peer_Handle;
      Data : System.Address;
      Len  : size_t) return int
   with Import, Convention => C, External_Name => "bssl_peer_write";

   function Peer_Read
     (P       : Peer_Handle;
      Out_Buf : System.Address;
      Max_Len : size_t) return int
   with Import, Convention => C, External_Name => "bssl_peer_read";

   function Peer_Key_Update
     (P                   : Peer_Handle;
      Request_Peer_Update : int) return int
   with Import, Convention => C, External_Name => "bssl_peer_key_update";

   function Peer_Shutdown (P : Peer_Handle) return int
   with Import, Convention => C, External_Name => "bssl_peer_shutdown";

   function Peer_Version (P : Peer_Handle) return Unsigned_16
   with Import, Convention => C, External_Name => "bssl_peer_version";

   function Peer_Cipher (P : Peer_Handle) return Unsigned_16
   with Import, Convention => C, External_Name => "bssl_peer_cipher";

   function Peer_Group (P : Peer_Handle) return Unsigned_16
   with Import, Convention => C, External_Name => "bssl_peer_group";

   function Peer_Session_Reused (P : Peer_Handle) return int
   with Import, Convention => C, External_Name => "bssl_peer_session_reused";

   function Peer_Has_Saved_Session (P : Peer_Handle) return int
   with Import, Convention => C, External_Name => "bssl_peer_has_saved_session";

   function Peer_Has_Cipher (P : Peer_Handle) return int
   with Import, Convention => C, External_Name => "bssl_peer_has_cipher";

   procedure Err_String (Err : Unsigned_32; Buf : out char_array; Len : size_t)
   with Import, Convention => C, External_Name => "bssl_err_string";

   function Peer_Export_Keying_Material
     (P           : Peer_Handle;
      Label       : char_array;
      Label_Len   : size_t;
      Context     : System.Address;
      Context_Len : size_t;
      Use_Context : int;
      Out_Buf     : System.Address;
      Out_Len     : size_t) return int
   with Import, Convention => C, External_Name => "bssl_peer_export_keying_material";

   function Eval_Server_CH
     (Min_Ver    : Unsigned_16;
      Max_Ver    : Unsigned_16;
      Cert_Path  : char_array;
      Key_Path   : char_array;
      Enable_PQ  : int;
      Data       : System.Address;
      Len        : size_t;
      Out_Alert  : access int;
      Out_Ver    : access Unsigned_16;
      Out_Is_HRR : access int) return int
   with Import, Convention => C, External_Name => "bssl_eval_server_ch";

end BSSL_TLS_Binding;
