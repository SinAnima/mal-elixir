defmodule MAL.ThreatModel.DSL do
  @moduledoc false

  @doc false
  defmacro model(name, opts \\ []) do
    quote do
      @mal_tm_ops {:new, [name: unquote(name)] ++ unquote(opts)}
    end
  end

  @doc false
  defmacro boundary(name, opts \\ []) do
    quote do
      @mal_tm_ops {:add, :boundary, unquote(name), unquote(opts)}
    end
  end

  @doc false
  defmacro actor(name, opts \\ []) do
    quote do
      @mal_tm_ops {:add, :actor, unquote(name), unquote(opts)}
    end
  end

  @doc false
  defmacro server(name, opts \\ []) do
    quote do
      @mal_tm_ops {:add, :server, unquote(name), unquote(opts)}
    end
  end

  @doc false
  defmacro process(name, opts \\ []) do
    quote do
      @mal_tm_ops {:add, :process, unquote(name), unquote(opts)}
    end
  end

  @doc false
  defmacro datastore(name, opts \\ []) do
    quote do
      @mal_tm_ops {:add, :datastore, unquote(name), unquote(opts)}
    end
  end

  @doc false
  defmacro external_entity(name, opts \\ []) do
    quote do
      @mal_tm_ops {:add, :external_entity, unquote(name), unquote(opts)}
    end
  end

  @doc false
  defmacro lambda(name, opts \\ []) do
    quote do
      @mal_tm_ops {:add, :lambda, unquote(name), unquote(opts)}
    end
  end

  @doc false
  defmacro llm(name, opts \\ []) do
    quote do
      @mal_tm_ops {:add, :llm, unquote(name), unquote(opts)}
    end
  end

  @doc false
  defmacro agent(name, opts \\ []) do
    quote do
      @mal_tm_ops {:add, :agent, unquote(name), unquote(opts)}
    end
  end

  @doc false
  defmacro asset(name, opts \\ []) do
    quote do
      @mal_tm_ops {:add, :asset, unquote(name), unquote(opts)}
    end
  end

  @doc false
  defmacro data(name, opts \\ []) do
    quote do
      @mal_tm_ops {:data, unquote(name), unquote(opts)}
    end
  end

  @doc false
  defmacro flow(name, source, sink, opts \\ []) do
    quote do
      @mal_tm_ops {:flow, unquote(name), unquote(source), unquote(sink), unquote(opts)}
    end
  end

  @doc false
  defmacro req_reply(source, sink, name, opts \\ []) do
    quote do
      @mal_tm_ops {:req_reply, unquote(source), unquote(sink), unquote(name), unquote(opts)}
    end
  end

  @doc false
  defmacro reply(name, opts \\ []) do
    quote do
      @mal_tm_ops {:reply, unquote(name), unquote(opts)}
    end
  end
end
