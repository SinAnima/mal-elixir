defmodule MAL.ThreatModel.Schema do
  @moduledoc false

  @parents %{
    boundary: :element,
    dataflow: :element,
    actor: :element,
    asset: :element,
    server: :asset,
    process: :asset,
    datastore: :asset,
    external_entity: :asset,
    lambda: :asset,
    llm: :asset,
    agent: :asset
  }

  @class_names %{
    element: "Element",
    boundary: "Boundary",
    dataflow: "Dataflow",
    actor: "Actor",
    asset: "Asset",
    server: "Server",
    process: "Process",
    datastore: "Datastore",
    external_entity: "ExternalEntity",
    lambda: "Lambda",
    llm: "LLM",
    agent: "Agent",
    data: "Data"
  }

  @names_to_kind Map.new(@class_names, fn {kind, name} -> {name, kind} end)

  @own_fields %{
    element: %{
      "description" => "",
      "inScope" => true,
      "maxClassification" => {:enum, "Classification", "UNKNOWN"},
      "minTLSVersion" => {:enum, "TLSVersion", "NONE"},
      "severity" => 0
    },
    actor: %{"port" => -1, "protocol" => "", "isAdmin" => false},
    asset: %{
      "port" => -1,
      "protocol" => "",
      "onAWS" => false,
      "handlesResources" => false,
      "usesEnvironmentVariables" => false,
      "OS" => ""
    },
    lambda: %{"onAWS" => true, "environment" => "", "implementsAPI" => false},
    server: %{
      "usesSessionTokens" => false,
      "usesCache" => false,
      "usesVPN" => false,
      "usesXMLParser" => false
    },
    external_entity: %{"hasPhysicalAccess" => false},
    agent: %{"usesExternalTools" => false, "validatesToolLaunchConfig" => false},
    llm: %{
      "isThirdParty" => true,
      "isSelfHosted" => false,
      "processesPersonalData" => false,
      "retainsUserData" => false,
      "hasAgentCapabilities" => false,
      "hasAccessToSensitiveSystems" => false,
      "executesCode" => false,
      "hasContentFiltering" => false,
      "hasSystemPrompt" => true,
      "processesUntrustedInput" => true,
      "hasRAG" => false,
      "hasFineTuning" => false
    },
    process: %{
      "codeType" => "Unmanaged",
      "implementsCommunicationProtocol" => false,
      "tracksExecutionFlow" => false,
      "implementsAPI" => false,
      "environment" => "",
      "allowsClientSideScripting" => false
    },
    datastore: %{
      "onRDS" => false,
      "storesLogData" => false,
      "storesPII" => false,
      "storesSensitiveData" => false,
      "isSQL" => true,
      "isShared" => false,
      "hasWriteAccess" => false,
      "type" => {:enum, "DatastoreType", "UNKNOWN"}
    },
    dataflow: %{
      "isResponse" => false,
      "srcPort" => -1,
      "dstPort" => -1,
      "tlsVersion" => {:enum, "TLSVersion", "NONE"},
      "protocol" => "",
      "order" => -1,
      "implementsCommunicationProtocol" => false,
      "note" => "",
      "usesVPN" => false,
      "usesSessionTokens" => false
    }
  }

  @data_fields %{
    "description" => "",
    "format" => "",
    "classification" => {:enum, "Classification", "UNKNOWN"},
    "isPII" => false,
    "isCredentials" => false,
    "credentialsLife" => {:enum, "Lifetime", "NONE"},
    "isStored" => false,
    "isDestEncryptedAtRest" => false,
    "isSourceEncryptedAtRest" => false,
    "lifetime" => nil
  }

  @controls %{
    "authenticatesDestination" => false,
    "authenticatesSource" => false,
    "authenticationScheme" => "",
    "authorizesSource" => false,
    "checksDestinationRevocation" => false,
    "checksInputBounds" => false,
    "definesConnectionTimeout" => false,
    "disablesDTD" => false,
    "disablesiFrames" => false,
    "encodesHeaders" => false,
    "encodesOutput" => false,
    "encryptsCookies" => false,
    "encryptsSessionData" => false,
    "handlesCrashes" => false,
    "handlesInterruptions" => false,
    "handlesResourceConsumption" => false,
    "hasAccessControl" => false,
    "implementsAuthenticationScheme" => false,
    "implementsCSRFToken" => false,
    "implementsNonce" => false,
    "implementsPOLP" => false,
    "implementsServerSideValidation" => false,
    "implementsStrictHTTPValidation" => false,
    "invokesScriptFilters" => false,
    "isEncrypted" => false,
    "isEncryptedAtRest" => false,
    "isHardened" => false,
    "isResilient" => false,
    "providesConfidentiality" => false,
    "providesIntegrity" => false,
    "sanitizesInput" => false,
    "tracksExecutionFlow" => false,
    "usesCodeSigning" => false,
    "usesEncryptionAlgorithm" => "",
    "usesMFA" => false,
    "usesParameterizedInput" => false,
    "usesSecureFunctions" => false,
    "usesStrongSessionIdentifiers" => false,
    "usesVPN" => false,
    "validatesContentType" => false,
    "validatesHeaders" => false,
    "validatesInput" => false,
    "verifySessionIdentifiers" => false
  }

  @structural ~w(name controls levels sourceFiles assumptions overrides findings inBoundary data inputs outputs source sink response responseTo)

  @classification ~w(UNKNOWN PUBLIC RESTRICTED SENSITIVE SECRET TOP_SECRET)
  @tls ~w(NONE SSLv1 SSLv2 SSLv3 TLSv10 TLSv11 TLSv12 TLSv13)
  @lifetime %{
    "NONE" => "NONE",
    "UNKNOWN" => "UNKNOWN",
    "SHORT" => "SHORT",
    "SHORT_LIVED" => "SHORT",
    "LONG" => "LONG",
    "LONG_LIVED" => "LONG",
    "AUTO" => "AUTO",
    "AUTO_REVOKABLE" => "AUTO",
    "MANUAL" => "MANUAL",
    "MANUALLY_REVOKABLE" => "MANUAL",
    "HARDCODED" => "HARDCODED"
  }
  @datastore ~w(UNKNOWN FILE_SYSTEM SQL LDAP AWS_S3)
  @action ~w(NO_ACTION RESTRICT IGNORE)

  @ranks %{
    "Classification" => @classification,
    "TLSVersion" => @tls
  }

  @field_names Map.keys(@data_fields) ++
                 Map.keys(@controls) ++
                 Enum.flat_map(@own_fields, fn {_kind, fields} -> Map.keys(fields) end) ++
                 @structural

  @kind_defaults (
                   parents = @parents
                   own = @own_fields

                   chain = fn chain, kind ->
                     case Map.fetch(parents, kind) do
                       {:ok, parent} -> chain.(chain, parent) ++ [kind]
                       :error -> [kind]
                     end
                   end

                   Map.new([:element | Map.keys(parents)], fn kind ->
                     merged =
                       Enum.reduce(chain.(chain, kind), %{}, fn step, acc ->
                         Map.merge(acc, Map.get(own, step, %{}))
                       end)

                     {kind, merged}
                   end)
                 )

  @snake_to_camel Map.new(Enum.uniq(@field_names), fn camel ->
                    snake =
                      camel
                      |> String.replace(~r/([A-Z]+)([A-Z][a-z])/, "\\1_\\2")
                      |> String.replace(~r/([a-z\d])([A-Z])/, "\\1_\\2")
                      |> String.downcase()

                    {snake, camel}
                  end)

  @doc false
  @spec kind?(term()) :: boolean()
  def kind?(kind), do: is_map_key(@class_names, kind) and kind != :data

  @doc false
  @spec class_name(atom()) :: String.t()
  def class_name(kind), do: Map.fetch!(@class_names, kind)

  @doc false
  @spec kind(String.t()) :: {:ok, atom()} | :error
  def kind(name) when is_binary(name), do: Map.fetch(@names_to_kind, name)

  @doc false
  @spec kind_of?(atom(), atom()) :: boolean()
  def kind_of?(kind, kind), do: true

  def kind_of?(kind, ancestor) do
    case Map.fetch(@parents, kind) do
      {:ok, parent} -> kind_of?(parent, ancestor)
      :error -> false
    end
  end

  @doc false
  @spec parents(atom()) :: [atom()]
  def parents(kind), do: parents(kind, [])

  @doc false
  @spec defaults(atom()) :: map()
  def defaults(kind), do: Map.fetch!(@kind_defaults, kind)

  @doc false
  @spec data_default(String.t()) :: term()
  def data_default(name), do: Map.get(@data_fields, name)

  @doc false
  @spec data_field?(String.t()) :: boolean()
  def data_field?(name), do: name == "name" or is_map_key(@data_fields, name)

  @doc false
  @spec field?(atom(), String.t()) :: boolean()
  def field?(kind, name) do
    name in @structural or Map.has_key?(defaults(kind), name) or control?(name)
  end

  @doc false
  @spec control?(String.t()) :: boolean()
  def control?(name), do: is_map_key(@controls, name)

  @doc false
  @spec control_default(String.t()) :: term()
  def control_default(name), do: Map.fetch!(@controls, name)

  @doc false
  @spec controls() :: map()
  def controls, do: @controls

  @doc false
  @spec default(atom(), String.t()) :: term()
  def default(kind, name), do: Map.get(defaults(kind), name)

  @doc false
  @spec canonical_key(atom() | String.t()) :: String.t()
  def canonical_key(key) do
    text = to_string(key)
    Map.get(@snake_to_camel, text, text)
  end

  @doc false
  @spec classes() :: [String.t()]
  def classes do
    ~w(Actor Asset Server ExternalEntity Process Datastore Lambda LLM Agent Dataflow Boundary)
  end

  @doc false
  @spec describe(atom()) :: String.t()
  def describe(kind) do
    fields =
      kind
      |> defaults()
      |> Enum.sort()
      |> Enum.map_join("\n", fn {name, value} -> "  #{name} = #{inspect(value)}" end)

    controls =
      @controls
      |> Enum.sort()
      |> Enum.map_join("\n", fn {name, value} -> "  controls.#{name} = #{inspect(value)}" end)

    """
    #{class_name(kind)}
    #{fields}
    #{controls}
    """
    |> String.trim()
    |> Kernel.<>("\n")
  end

  @doc false
  @spec cast_enum(String.t(), term()) :: {:ok, {String.t(), String.t()}} | :error
  def cast_enum(enum, value) do
    member = value |> to_string() |> String.replace_prefix(enum <> ".", "")

    members =
      case enum do
        "Classification" -> @classification
        "TLSVersion" -> @tls
        "Lifetime" -> Map.keys(@lifetime)
        "DatastoreType" -> @datastore
        "Action" -> @action
      end

    normalized =
      if enum == "Lifetime" do
        Map.get(@lifetime, member)
      else
        if member in members, do: member
      end

    if is_binary(normalized), do: {:ok, {:enum, enum, normalized}}, else: :error
  end

  @doc false
  @spec rank({:enum, String.t(), String.t()}) :: {:ok, integer()} | :error
  def rank({:enum, enum, member}) do
    case Map.fetch(@ranks, enum) do
      {:ok, members} ->
        case Enum.find_index(members, &(&1 == member)) do
          nil -> :error
          index -> {:ok, index}
        end

      :error ->
        :error
    end
  end

  @doc false
  @spec own_fields() :: map()
  def own_fields, do: @own_fields

  @doc false
  @spec data_fields() :: map()
  def data_fields, do: @data_fields

  defp parents(kind, acc) do
    case Map.fetch(@parents, kind) do
      {:ok, parent} -> parents(parent, [parent | acc])
      :error -> acc
    end
  end
end
