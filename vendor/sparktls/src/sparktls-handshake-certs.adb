with SPARKTLS.HS_Pool;
with SPARKTLS.RFLX_Bridge; use SPARKTLS.RFLX_Bridge;
with SPARKTLS.RFLX_Borrow;
with RFLX.TLS_Handshake.TLS_1_2_Certificate;
with RFLX.TLS_Handshake.TLS_1_2_Certificate_Entries;
with RFLX.TLS_Handshake.TLS_1_2_Certificate_Entry;

package body SPARKTLS.Handshake.Certs
  with SPARK_Mode => On
is

   pragma Unevaluated_Use_Of_Old (Allow);
   use type RBT.Length;
   use type RBT.Index;
   use type RBT.Bytes_Ptr;
   use type RBT.Bit_Length;

   ------------------------------------------------------------------
   --  RFLX-to-X.509 single-copy parse helpers shared by TLS 1.2 & 1.3
   ------------------------------------------------------------------

   procedure Parse_And_Store_Peer_Leaf
     (Cert_RFLX : in     RBT.Bytes;
      D         : in out SPARKTLS.HS_Pool.HS_Data;
      C_Len     : in     N32)
   is
      P_OK : Boolean;
   begin
      --  Ordering discipline: clear Present before mutating DER/Cert so
      --  Pool_Entry's predicate is only checked when Present becomes True.
      D.Peer_Leaf.Present := False;
      D.Peer_Leaf.DER_Len := X509.N32 (C_Len);
      for I in N32 range 0 .. C_Len - 1 loop
         pragma Loop_Invariant (I in 0 .. C_Len - 1 and RBT.Index (I + 1) in Cert_RFLX'Range);
         D.Peer_Leaf.DER (X509.N32 (I)) := Byte (Cert_RFLX (RBT.Index (I + 1)));
      end loop;
      X509.Parse (D.Peer_Leaf.DER (0 .. X509.N32 (C_Len) - 1), D.Peer_Leaf.Cert, P_OK);
      if P_OK and then X509.Is_Valid (D.Peer_Leaf.Cert) then
         X509.Lemma_Name_Constraints_Vetted_In
           (D.Peer_Leaf.DER, D.Peer_Leaf.DER_Len, D.Peer_Leaf.Cert);
         D.Peer_Leaf.Present := True;
      else
         D.Peer_Leaf.Present := False;
      end if;
   end Parse_And_Store_Peer_Leaf;

   procedure Parse_And_Store_Intermediate
     (Cert_RFLX : in  RBT.Bytes;
      C_Len     : in  N32;
      Target    : out Pool_Entry;
      OK        : out Boolean)
   is
      DER_Copy : Cert_DER_Buf := (others => 0);
      C        : X509.Certificate;
      P_OK     : Boolean;
   begin
      for I in N32 range 0 .. C_Len - 1 loop
         pragma
           Loop_Invariant
             (I in 0 .. C_Len - 1
                and I <= N32 (Max_Cert_DER) - 1
                and RBT.Index (I + 1) in Cert_RFLX'Range);
         DER_Copy (X509.N32 (I)) := X509.Byte (Cert_RFLX (RBT.Index (I + 1)));
      end loop;
      X509.Parse (DER_Copy (0 .. X509.N32 (C_Len) - 1), C, P_OK);
      if P_OK and then X509.Is_Valid (C) then
         X509.Lemma_Name_Constraints_Vetted_In (DER_Copy, X509.N32 (C_Len), C);
         Target := (Cert => C, DER => DER_Copy, DER_Len => X509.N32 (C_Len), Present => True);
         OK := True;
      else
         Target := (Cert => C, DER => (others => 0), DER_Len => 0, Present => False);
         OK := False;
      end if;
   end Parse_And_Store_Intermediate;

   procedure Parse_Certificate_Chain_12
     (HC     : in out Engaged_Context;
      D      : in out SPARKTLS.HS_Pool.HS_Data;
      HS_Msg : in Byte_Seq;
      OK     : out Boolean;
      Err    : out Error_Code)
   is
      package C12 renames RFLX.TLS_Handshake.TLS_1_2_Certificate;
      package C12_Entries renames RFLX.TLS_Handshake.TLS_1_2_Certificate_Entries;
      package C12_Entry renames RFLX.TLS_Handshake.TLS_1_2_Certificate_Entry;
      Body_Len : constant N32 := N32 (HS_Msg'Length) - 4;
      Buf      : RBT.Bytes_Ptr;
      Holder : aliased SPARKTLS.RFLX_Borrow.Bounds_Holder;
      Ctx      : C12.Context;
      Cert_Idx : Natural := 0;
   begin
      D.Peer_Leaf.Present := False;
      D.Peer_Leaf.DER_Len := 0;
      D.Peer_Int_Count := 0;
      OK := False;
      Err := Decode_Error;

      if Body_Len < 3 then
         return;
      end if;

      declare
         List_Len : constant N32 :=
           N32 (HS_Msg (HS_Msg'First + 4)) * 65536 + N32 (HS_Msg (HS_Msg'First + 5)) * 256
           + N32 (HS_Msg (HS_Msg'First + 6));
      begin
         if List_Len /= Body_Len - 3 then
            return;
         end if;
      end;

      SPARKTLS.RFLX_Borrow.Borrow_Read (HS_Msg, HS_Msg'First + 4, Body_Len, Holder, Buf);
      C12.Initialize (Ctx, Buf, Written_Last => RBT.Bit_Length (Body_Len) * 8);
      C12.Verify_Message (Ctx);

      if not C12.Well_Formed_Message (Ctx) then
         C12.Take_Buffer (Ctx, Buf);
         SPARKTLS.RFLX_Borrow.Discard (Buf);
         return;
      end if;

      if C12.Field_Size (Ctx, C12.F_Certificate_List) > 0 then
         declare
            Entries_Ctx : C12_Entries.Context;
            Bad_Leaf    : Boolean := False;
         begin
            if not C12.Has_Buffer (Ctx) then
               return;
            end if;
            if not (C12.Valid_Next (Ctx, C12.F_Certificate_List)
                    and then C12.Field_First (Ctx, C12.F_Certificate_List) rem RBT.Byte'Size = 1
                    and then C12.Available_Space (Ctx, C12.F_Certificate_List)
                             >= C12.Field_Size (Ctx, C12.F_Certificate_List)
                    and then C12.Field_Condition (Ctx, C12.F_Certificate_List))
            then
               C12.Take_Buffer (Ctx, Buf);
               SPARKTLS.RFLX_Borrow.Discard (Buf);
               return;
            end if;

            C12.Switch_To_Certificate_List (Ctx, Entries_Ctx);
            while C12_Entries.Has_Element (Entries_Ctx) and then Cert_Idx <= Max_Pool_Size loop
               pragma Loop_Invariant (C12_Entries.Has_Buffer (Entries_Ctx));
               pragma Loop_Invariant (C12_Entries.Valid (Entries_Ctx));
               pragma Loop_Invariant (Hash_Len (HC.Neg) = Hash_Len (HC.Neg)'Loop_Entry);
               pragma Loop_Invariant (if HC.Cfg.Local'Loop_Entry /= null then HC.Cfg.Local /= null);
               pragma
                 Loop_Invariant
                   (if HC.Cfg.Local'Loop_Entry /= null and then HC.Cfg.Local'Loop_Entry.Has_Identity
                      then HC.Cfg.Local /= null and then HC.Cfg.Local.Has_Identity);
               pragma
                 Loop_Invariant
                   (if HC.Cfg.Local'Loop_Entry /= null
                        and then SPARKTLS.Handshake.Server_Msgs.Local_Config_Valid
                                   (HC.Cfg.Local'Loop_Entry)
                      then
                        HC.Cfg.Local /= null
                        and then SPARKTLS.Handshake.Server_Msgs.Local_Config_Valid (HC.Cfg.Local));

               declare
                  E_Ctx : C12_Entry.Context;
               begin
                  C12_Entries.Switch (Entries_Ctx, E_Ctx);
                  C12_Entry.Verify_Message (E_Ctx);

                  if C12_Entry.Well_Formed_Message (E_Ctx) then
                     declare
                        C_Len : constant N32 := N32 (C12_Entry.Get_Cert_Data_Length (E_Ctx));
                     begin
                        if C_Len > 0 and then C_Len <= N32 (Max_Cert_DER) then
                           declare
                              Cert_RFLX : RBT.Bytes (1 .. RBT.Index (C_Len));
                           begin
                              pragma Assert (Cert_RFLX'First = 1);
                              pragma Assert (Cert_RFLX'Length = RBT.Length (C_Len));
                              C12_Entry.Get_Cert_Data (E_Ctx, Cert_RFLX);
                              if Cert_Idx = 0 then
                                 Parse_And_Store_Peer_Leaf (Cert_RFLX, D, C_Len);
                              elsif D.Peer_Int_Count < Max_Pool_Size then
                                 declare
                                    Idx  : constant Natural := D.Peer_Int_Count;
                                    P_OK : Boolean;
                                 begin
                                    Parse_And_Store_Intermediate
                                      (Cert_RFLX, C_Len, D.Peer_Ints (Idx), P_OK);
                                    if P_OK then
                                       D.Peer_Int_Count := D.Peer_Int_Count + 1;
                                    end if;
                                 end;
                              end if;
                           end;
                           Cert_Idx := Cert_Idx + 1;
                        else
                           --  Empty or oversize entry: never promote a later
                           --  intermediate into Peer_Leaf.
                           if Cert_Idx = 0 then
                              Bad_Leaf := True;
                           end if;
                           Cert_Idx := Cert_Idx + 1;
                        end if;
                     end;
                  end if;

                  if C12_Entries.Has_Buffer (Entries_Ctx)
                    or else not C12_Entries.Has_Element (Entries_Ctx)
                    or else not C12_Entries.Valid (Entries_Ctx)
                    or else not C12_Entry.Has_Buffer (E_Ctx)
                  then
                     return;
                  end if;
                  pragma Assert (not C12_Entries.Has_Buffer (Entries_Ctx));
                  pragma Assert (C12_Entries.Has_Element (Entries_Ctx));
                  pragma Assert (C12_Entries.Valid (Entries_Ctx));
                  pragma Assert (C12_Entry.Has_Buffer (E_Ctx));
                  C12_Entries.Update (Entries_Ctx, E_Ctx);
                  if not C12_Entries.Has_Buffer (Entries_Ctx) then
                     return;
                  end if;
                  if not C12_Entries.Valid (Entries_Ctx) then
                     C12_Entries.Take_Buffer (Entries_Ctx, Buf);
                     SPARKTLS.RFLX_Borrow.Discard (Buf);
                     return;
                  end if;
                  pragma Assert (C12_Entries.Has_Buffer (Entries_Ctx));
                  pragma Assert (C12_Entries.Valid (Entries_Ctx));
               end;
            end loop;

            C12_Entries.Take_Buffer (Entries_Ctx, Buf);
            SPARKTLS.RFLX_Borrow.Discard (Buf);
            if Bad_Leaf then
               OK := False;
               Err := Decode_Error;
            else
               OK := True;
               Err := No_Error;
            end if;
            return;
         end;
      end if;

      C12.Take_Buffer (Ctx, Buf);
      SPARKTLS.RFLX_Borrow.Discard (Buf);
      OK := True;
      Err := No_Error;
   end Parse_Certificate_Chain_12;

end SPARKTLS.Handshake.Certs;
